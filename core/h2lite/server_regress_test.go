package h2lite

import (
	"bytes"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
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

// TestServerRegressSpinAfterBodyClose: a handler that closes its body (dropBody) and then writes into a zero window
// waits for the window and gives up at its WriteTimeout with RST_STREAM(CANCEL); before the fix it spun a core.
func TestServerRegressSpinAfterBodyClose(t *testing.T) {
	cfg := relaySettings
	cfg.WriteTimeout = 300 * time.Millisecond
	c, _ := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body.Close()
		w.Write([]byte("hello"))
	}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hdr("POST"), EndHeaders: true})
	reader := NewFrameReader(c, 1<<20)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		f, err := reader.ReadFrame()
		if err != nil {
			t.Fatalf("no RST_STREAM(CANCEL) on stream 1: %v", err)
		}
		if f.Type == FrameRSTStream && f.StreamID == 1 {
			if f.ErrCode() != ErrCodeCancel {
				t.Fatalf("RST_STREAM %v", f.ErrCode())
			}
			return
		}
	}
}

// TestServerRegressPingsDoNotKeepAnIdleConnection: PINGs alone do not reset the idle timeout.
func TestServerRegressPingsDoNotKeepAnIdleConnection(t *testing.T) {
	cfg := relaySettings
	cfg.IdleTimeout = 300 * time.Millisecond
	c, done := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	go func() {
		buf := make([]byte, 1<<16)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()
	stop := time.After(3 * time.Second)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			fr.WritePing(false, [8]byte{})
		case <-stop:
			t.Fatal("a PING-only connection was never closed as idle")
		}
	}
}

// TestServerRegressLargeHeadersFrame: one HEADERS frame larger than the header block bound ends the connection
// (no second frame-sized buffer per connection).
func TestServerRegressLargeHeadersFrame(t *testing.T) {
	c, done := rawServe(t, relaySettings, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	go func() {
		buf := make([]byte, 1<<16)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()
	block := make([]byte, 512<<10)
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block, EndHeaders: true, EndStream: true})
	select {
	case err := <-done:
		var ce ConnError
		if !errors.As(err, &ce) || ce.Code != ErrCodeEnhanceYourCalm {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a 512 KiB HEADERS frame was accepted")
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

// TestServerRegressOpenStreamClearsIdle: an open stream stops the idle timeout, so a handler busy longer than
// IdleTimeout (a carrier: hours) keeps its connection; without the clear every carrier ended at the idle timeout.
func TestServerRegressOpenStreamClearsIdle(t *testing.T) {
	cfg := relaySettings
	cfg.IdleTimeout = 300 * time.Millisecond
	c, done := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Second)
		w.Write([]byte("late"))
	}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hdr("GET"), EndHeaders: true, EndStream: true})
	reader := NewFrameReader(c, 1<<20)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		f, err := reader.ReadFrame()
		if err != nil {
			select {
			case err := <-done:
				t.Fatalf("the connection ended during the request: %v", err)
			default:
			}
			t.Fatalf("no response: %v", err)
		}
		if f.Type == FrameData && f.StreamID == 1 {
			return
		}
	}
}

// TestServerRegressHeaderListTooLarge: a header list past MaxHeaderListSize gets x/net's 431 and the connection
// goes on, its HPACK table consistent (the next request reuses a field the oversized block added to the table).
func TestServerRegressHeaderListTooLarge(t *testing.T) {
	cfg := relaySettings
	cfg.MaxHeaderListSize = 16704
	c, _ := rawServe(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Small") != "indexed" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	block := func(fields ...hpack.HeaderField) []byte {
		buf.Reset()
		for _, f := range append([]hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "a"}, {Name: ":path", Value: "/"}}, fields...) {
			enc.WriteField(f)
		}
		return bytes.Clone(buf.Bytes())
	}
	// X-Small after the limit is crossed: decoded (and indexed) but not emitted.
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, EndStream: true,
		BlockFragment: block(hpack.HeaderField{Name: "x-big", Value: strings.Repeat("a", 17000)},
			hpack.HeaderField{Name: "x-small", Value: "indexed"})})
	// Indexed from the table the first block filled.
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndHeaders: true, EndStream: true,
		BlockFragment: block(hpack.HeaderField{Name: "x-small", Value: "indexed"})})
	reader := NewFrameReader(c, 1<<20)
	decoder := NewDecoder(4096, 1<<20)
	statuses := map[uint32]string{}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for len(statuses) < 2 {
		f, err := reader.ReadFrame()
		if err != nil {
			t.Fatalf("connection ended: %v (statuses %v)", err, statuses)
		}
		if f.Type == FrameHeaders {
			decoder.Decode(f.Payload, func(h HeaderField) error {
				if h.Name == ":status" {
					statuses[f.StreamID] = h.Value
				}
				return nil
			})
		}
	}
	if statuses[1] != "431" || statuses[3] != "418" {
		t.Fatalf("statuses %v, want 431 then 418", statuses)
	}
}
