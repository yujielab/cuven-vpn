package h2lite

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Regression tests for the adversarial review's findings; each fails on the code before its fix.

// TestCloseDoesNotWaitForBlockedWrite: a writer blocked on a peer that stopped reading never keeps Close waiting.
func TestCloseDoesNotWaitForBlockedWrite(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	cc := NewClientConn(client, DefaultClientConfig(1<<20))
	stopReading := make(chan struct{})
	go func() { // read until told to stop; the peer then never reads again
		buf := make([]byte, 64<<10)
		for {
			select {
			case <-stopReading:
				return
			default:
			}
			server.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			server.Read(buf)
		}
	}()
	go server.Write(append(AppendSettings(nil, []Setting{{SettingInitialWindowSize, 1 << 30}}), AppendWindowUpdate(nil, 0, 1<<30)...))
	s, err := cc.NewStream(t.Context(), Request{Method: "POST", Scheme: "https", Authority: "a.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	close(stopReading)
	time.Sleep(50 * time.Millisecond)
	go s.Write(make([]byte, 8<<20)) // blocks: nobody reads
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		s.Close()
		cc.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited behind a blocked write")
	}
}

// TestConnWindowReturnedOnClose: closing a stream with unread data returns its connection credit.
func TestConnWindowReturnedOnClose(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 30_000))
	}), nil)
	cfg := DefaultClientConfig(65535)
	cfg.ConnWindowUpdate = 0
	cc := dialClient(t, addr, cfg)
	for i := range 6 {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		s, err := cc.NewStream(ctx, get("/"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Response(ctx); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		// Wait until the body arrived, read one byte, close.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			cc.mu.Lock()
			n, ended := s.buf.Len(), s.recvEnded
			cc.mu.Unlock()
			if n >= 30_000 || ended {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		s.Read(make([]byte, 1))
		s.Close()
		cancel()
	}
}

// TestStreamsForgottenAtEOF: a stream read to its end frees its MAX_CONCURRENT_STREAMS slot without Close.
func TestStreamsForgottenAtEOF(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "x")
	}), func(s *http.Server) { s.HTTP2.MaxConcurrentStreams = 2 })
	cc := dialClient(t, addr, DefaultClientConfig(1<<20))
	client := &http.Client{Transport: cc}
	for i := range 6 {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		request, _ := http.NewRequestWithContext(ctx, "GET", "https://relay.test/", nil)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.ReadAll(response.Body) // read to the end, never Close
		cancel()
	}
}

// TestRoundTripUnknownLengthBody: a body of unknown length (ContentLength 0, non-nil Body) is sent.
func TestRoundTripUnknownLengthBody(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Write(body)
	}), nil)
	cc := dialClient(t, addr, DefaultClientConfig(1<<20))
	request, _ := http.NewRequest("POST", "https://relay.test/", io.NopCloser(strings.NewReader("payload")))
	request.ContentLength = 0
	if request.Body == nil {
		t.Fatal("test setup")
	}
	response, err := cc.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "payload" {
		t.Fatalf("server got %q", body)
	}
}

// scriptedServer answers the client's first flight with frames and returns the client connection.
func scriptedServer(t *testing.T, frames []byte) (*ClientConn, net.Conn) {
	client, server := net.Pipe()
	t.Cleanup(func() { server.Close() })
	cc := NewClientConn(client, DefaultClientConfig(1<<20))
	t.Cleanup(func() { cc.Close() })
	go func() {
		go io.Copy(io.Discard, server)
		server.Write(frames)
	}()
	return cc, server
}

// TestEOFSurvivesResetNoError: RST_STREAM(NO_ERROR) after a complete response keeps it complete (RFC 9113 §8.1).
func TestEOFSurvivesResetNoError(t *testing.T) {
	frames := AppendSettings(nil, nil)
	frames = AppendHeaders(frames, 1, NewEncoder(4096).AppendBlock(nil, []HeaderField{{Name: ":status", Value: "200"}}), false, 0, DefaultMaxFrameSize)
	frames = AppendData(frames, 1, []byte("hello"), true, 0)
	frames = AppendRSTStream(frames, 1, ErrCodeNo)
	cc, _ := scriptedServer(t, frames)
	s, err := cc.NewStream(t.Context(), Request{Method: "POST", Scheme: "https", Authority: "a.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Response(t.Context()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // let the reset arrive
	body, err := io.ReadAll(s)
	if err != nil || string(body) != "hello" {
		t.Fatalf("body %q, %v", body, err)
	}
}

// TestPaddingReceivedIsCredited: padding in received DATA counts against the window and is returned at once.
func TestPaddingReceivedIsCredited(t *testing.T) {
	frames := AppendSettings(nil, nil)
	frames = AppendHeaders(frames, 1, NewEncoder(4096).AppendBlock(nil, []HeaderField{{Name: ":status", Value: "200"}}), false, 0, DefaultMaxFrameSize)
	frames = AppendData(frames, 1, []byte("x"), false, 200)
	cc, _ := scriptedServer(t, frames)
	s, err := cc.NewStream(t.Context(), get("/"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Response(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cc.mu.Lock()
	left, window := cc.recvConn.left+int64(cc.recvConn.consumed), int64(cc.recvConn.window)
	cc.mu.Unlock()
	if left != window {
		t.Fatalf("connection credit %d of %d after reading everything", left, window)
	}
}

func TestPingBeforeFirstStream(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	cc := NewClientConn(client, DefaultClientConfig(1<<20))
	defer cc.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := cc.Ping(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("Ping before the preface: %v (it must fail at once)", err)
	}
}

// TestFloodsEndTheConnection: a CONTINUATION flood and malformed openings end the connection with an error.
func TestFloodsEndTheConnection(t *testing.T) {
	flood := AppendSettings(nil, nil)
	flood = AppendFrameHeader(flood, 1, FrameHeaders, 0, 1)
	flood = append(flood, 0x88)
	for range maxContinuations + 5 {
		flood = append(AppendFrameHeader(flood, 100, FrameContinuation, 0, 1), make([]byte, 100)...)
	}
	for name, script := range map[string][]byte{
		"continuation flood":     flood,
		"not SETTINGS first":     AppendPing(nil, false, [8]byte{}),
		"DATA on an idle stream": append(AppendSettings(nil, nil), AppendData(nil, 9, []byte("x"), false, 0)...),
		"push enabled":           append(AppendSettings(nil, []Setting{{SettingEnablePush, 1}}), serverFlight()...),
		"window over 2^31-1":     append(AppendSettings(nil, []Setting{{SettingInitialWindowSize, 1 << 31}}), serverFlight()...),
	} {
		client, server := net.Pipe()
		cc := NewClientConn(client, DefaultClientConfig(1<<20))
		go io.Copy(io.Discard, server)
		go server.Write(script) // the server stays open: only the client may end it
		go cc.NewStream(context.Background(), get("/"))
		select {
		case <-cc.Done():
			var ce ConnError
			if err := cc.Err(); err == nil || !errorsAs(err, &ce) {
				t.Errorf("%s: ended with %v, want a connection error", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: the connection did not end", name)
		}
		cc.Close()
		server.Close()
	}
}

func errorsAs(err error, target *ConnError) bool {
	ce, ok := err.(ConnError)
	if ok {
		*target = ce
	}
	return ok
}

var _ = bytes.Equal
