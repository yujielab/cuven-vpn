package h2lite

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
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

// headerLimitOutcome serves one connection with serve and reports, per request stream, its :status or the
// connection's GOAWAY code, for the header-limit cases of TestServerRegressHeaderListTooLarge.
func headerLimitOutcome(t *testing.T, serve func(net.Conn), blocks [][]byte) []string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			serve(c)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(ClientPreface))
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	for i, block := range blocks {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: block, EndHeaders: true, EndStream: true})
	}
	reader := NewFrameReader(c, 1<<20)
	decoder := NewDecoder(4096, 1<<20)
	outcome := make([]string, len(blocks))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for answered := 0; answered < len(blocks); {
		f, err := reader.ReadFrame()
		if err != nil {
			t.Fatalf("no answer: %v (so far %q)", err, outcome)
		}
		switch f.Type {
		case FrameGoAway:
			for i := range outcome {
				if outcome[i] == "" {
					outcome[i] = fmt.Sprintf("GOAWAY %d", uint32(f.ErrCode()))
				}
			}
			return outcome
		case FrameHeaders:
			decoder.Decode(f.Payload, func(h HeaderField) error {
				if h.Name == ":status" && f.StreamID%2 == 1 && int(f.StreamID/2) < len(outcome) && outcome[f.StreamID/2] == "" {
					outcome[f.StreamID/2] = h.Value
					answered++
				}
				return nil
			})
		}
	}
	return outcome
}

// TestServerRegressHeaderListTooLarge is differential against x/net's server with the relay's limit (MaxHeaderBytes
// 16384, which announces 16704, as h2liteRelayConfig): many fields past the limit together get 431 and the
// connection goes on, its HPACK table consistent (the next request reuses a field the oversized block indexed); one
// header string longer than the limit is a connection error (GOAWAY COMPRESSION_ERROR).
func TestServerRegressHeaderListTooLarge(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Small") != "indexed" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusTeapot)
	})
	servers := map[string]func(net.Conn){
		"h2lite": func(c net.Conn) {
			cfg := relaySettings
			cfg.MaxHeaderListSize = 16704
			ServeConn(c, cfg, handler)
		},
		"x/net": func(c net.Conn) {
			(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: handler, BaseConfig: &http.Server{MaxHeaderBytes: 16384}})
		},
	}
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
	many := func() [][]byte {
		var fields []hpack.HeaderField
		for i := range 20 {
			fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x-f%d", i), Value: strings.Repeat("a", 1000)})
		}
		// X-Small after the limit is crossed: decoded (and indexed) but not emitted; the second request indexes it.
		fields = append(fields, hpack.HeaderField{Name: "x-small", Value: "indexed"})
		return [][]byte{block(fields...), block(hpack.HeaderField{Name: "x-small", Value: "indexed"})}
	}
	long := func() [][]byte {
		return [][]byte{block(hpack.HeaderField{Name: "x-big", Value: strings.Repeat("a", 17000)})}
	}
	for name, c := range map[string]struct {
		blocks func() [][]byte
		want   []string
	}{
		"many fields":  {many, []string{"431", "418"}},
		"one long one": {long, []string{"GOAWAY 9"}},
		// A size update after the first fields, with an empty dynamic table: accepted by x/net, so here.
		// Two leading size updates while the table holds an entry (request 1 indexed x-small): x/net refuses the
		// second, as any representation ends its first-field state.
		"two leading size updates": {func() [][]byte {
			first := block(hpack.HeaderField{Name: "x-small", Value: "indexed"})
			second := []byte{0x3f, 0xe1, 0x1f, 0x3f, 0xe1, 0x1f, 0x82, 0x87, 0x84, 0x01, 0x01, 'a'}
			return [][]byte{first, second}
		}, []string{"418|GOAWAY 9", "GOAWAY 9"}}, // request 1's answer races the GOAWAY
		"late size update, empty table": {func() [][]byte {
			raw := []byte{0x82, 0x87, 0x84, 0x20, 0x01, 0x01, 'a'} // GET, https, /, size 0, :authority a
			raw = append(raw, 0x00, 0x07)
			raw = append(raw, "x-small"...)
			raw = append(raw, 0x07)
			raw = append(raw, "indexed"...)
			return [][]byte{raw}
		}, []string{"418"}},
		// Name and value each within the limit, together past it: 431 on both (x/net bounds each string alone).
		"long name and value": {func() [][]byte {
			return [][]byte{block(hpack.HeaderField{Name: "x-" + strings.Repeat("n", 8000), Value: strings.Repeat("v", 9000)})}
		}, []string{"431"}},
		"value of the limit less one": {func() [][]byte {
			return [][]byte{block(hpack.HeaderField{Name: "x-b", Value: strings.Repeat("v", 16703)})}
		}, []string{"431"}},
	} {
		got := map[string][]string{}
		for server, serve := range servers {
			enc = hpack.NewEncoder(&buf) // a fresh table per connection
			got[server] = headerLimitOutcome(t, serve, c.blocks())
		}
		matches := func(got []string) bool {
			// A want may list alternatives, "a|b", where the order of answers is a race.
			return slices.EqualFunc(got, c.want, func(g, w string) bool { return slices.Contains(strings.Split(w, "|"), g) })
		}
		if !matches(got["h2lite"]) || !matches(got["x/net"]) {
			t.Errorf("%s: h2lite %q, x/net %q, want %q", name, got["h2lite"], got["x/net"], c.want)
		}
	}
}
