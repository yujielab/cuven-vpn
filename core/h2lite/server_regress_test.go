package h2lite

import (
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// rawServe serves one TCP connection with a small send buffer (the review's rig).
func rawServe(t *testing.T, cfg ServerConfig, h http.Handler) (net.Conn, chan error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.(*net.TCPConn).SetWriteBuffer(4096)
		done <- ServeConn(c, cfg, h)
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, done
}

func hdr(method string) []byte {
	return NewEncoder(4096).AppendBlock(nil, []HeaderField{{":method", method, false}, {":scheme", "https", false}, {":authority", "a", false}, {":path", "/", false}})
}

func cpu() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// A handler that closes the body (dropBody) and then writes into a zero window spins.
func TestServerRegressSpinAfterBodyClose(t *testing.T) {
	var returned atomic.Bool
	cfg := relaySettings
	cfg.WriteTimeout = 300 * time.Millisecond
	c, _ := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body.Close()
		w.Write([]byte("hello"))
		returned.Store(true)
	}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hdr("POST"), EndHeaders: true})
	go func() {
		buf := make([]byte, 1<<16)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	start := cpu()
	time.Sleep(2 * time.Second)
	used := cpu() - start
	t.Logf("CPU in 2s: %v, handler returned: %v (WriteTimeout 300ms)", used, returned.Load())
	if used > time.Second || !returned.Load() {
		t.Errorf("spin: cpu %v returned %v", used, returned.Load())
	}
}

// A body that arrived with END_STREAM but the handler never read: its connection credit is never returned.
func TestServerRegressConnCreditLeak(t *testing.T) {
	cfg := relaySettings
	c, _ := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
	}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	var credit atomic.Int64
	go func() {
		r := NewFrameReader(c, 1<<20)
		for {
			f, err := r.ReadFrame()
			if err != nil {
				return
			}
			if f.Type == FrameWindowUpdate && f.StreamID == 0 {
				credit.Add(int64(f.WindowIncrement()))
			}
		}
	}()
	body := make([]byte, 16000)
	sent := 0
	for i := uint32(1); i < 40; i += 2 {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: i, BlockFragment: hdr("POST"), EndHeaders: true})
		fr.WriteData(i, true, body)
		sent += len(body)
		time.Sleep(40 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	got := credit.Load() - int64(relaySettings.ConnWindowUpdate)
	t.Logf("sent %d body bytes, connection credit returned %d", sent, got)
	if got < int64(sent)-4096 {
		t.Errorf("leaked %d bytes of connection window", int64(sent)-got)
	}
}

// After the last stream ends, the read loop keeps no deadline: the idle timeout never starts.
func TestServerRegressIdleAfterRequest(t *testing.T) {
	cfg := relaySettings
	cfg.IdleTimeout = 300 * time.Millisecond
	c, done := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	fr.WriteSettingsAck()
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hdr("GET"), EndHeaders: true, EndStream: true})
	go func() {
		buf := make([]byte, 1<<16)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()
	select {
	case err := <-done:
		t.Logf("closed: %v", err)
	case <-time.After(3 * time.Second):
		t.Errorf("connection still open 3s after its last stream with IdleTimeout 300ms")
	}
}

// No streams, the peer never reads and floods PINGs: the read loop's blocked write ends at WriteStall.
func TestServerRegressPingFloodNoRead(t *testing.T) {
	cfg := relaySettings
	cfg.IdleTimeout = 300 * time.Millisecond
	cfg.WriteStall = time.Second
	c, done := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	c.(*net.TCPConn).SetReadBuffer(4096)
	go func() {
		c.Write([]byte(ClientPreface))
		fr := http2.NewFramer(c, c)
		fr.WriteSettings()
		for i := 0; i < 200000; i++ {
			if fr.WritePing(false, [8]byte{}) != nil {
				return
			}
		}
	}()
	select {
	case err := <-done:
		t.Logf("closed: %v", err)
	case <-time.After(4 * time.Second):
		t.Errorf("connection pinned: no idle close while the peer does not read")
	}
}

// TestServerRegressFlushError: http.ResponseController.Flush reports a write that failed.
func TestServerRegressFlushError(t *testing.T) {
	result := make(chan error, 1)
	c, _ := rawServe(t, relaySettings, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		w.Write([]byte("late"))
		result <- http.NewResponseController(w).Flush()
	}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hdr("GET"), EndHeaders: true, EndStream: true})
	time.Sleep(100 * time.Millisecond)
	fr.WriteRSTStream(1, http2.ErrCodeCancel)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("Flush after the client's reset reported no error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not see the reset")
	}
}
