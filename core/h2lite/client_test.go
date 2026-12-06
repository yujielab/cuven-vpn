package h2lite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// startServer runs Go's standard HTTP/2 server (the relay's today) behind TLS with h2 only.
func startServer(t *testing.T, handler http.Handler, configure func(*http.Server)) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.Config.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerConnection: 8 << 20, MaxReceiveBufferPerStream: 8 << 20}
	if configure != nil {
		configure(server.Config)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func dialClient(t *testing.T, addr string, cfg ClientConfig) *ClientConn {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("h2 not negotiated")
	}
	cc := NewClientConn(conn, cfg)
	t.Cleanup(func() { cc.Close() })
	return cc
}

func get(path string) Request {
	return Request{Method: "GET", Scheme: "https", Authority: "relay.test", Path: path, EndStream: true}
}

func TestClientGet(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Host != "relay.test" || r.Header.Get("X-Test") != "yes" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("X-Reply", "ok")
		io.WriteString(w, "hello "+r.URL.Path)
	}), nil)
	cc := dialClient(t, addr, DefaultClientConfig(8<<20))
	for i := range 3 { // the first request carries the first flight; the others share the connection
		req := get(fmt.Sprintf("/p%d", i))
		req.Header = []HeaderField{{Name: "x-test", Value: "yes"}}
		s, err := cc.NewStream(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := s.Response(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(s)
		if err != nil || resp.Status != 200 || resp.Get("x-reply") != "ok" || string(body) != fmt.Sprintf("hello /p%d", i) {
			t.Fatalf("status %d, body %q, %v", resp.Status, body, err)
		}
	}
}

// TestClientStreamingEcho runs a long bidirectional stream, as the TCP carrier does, past every window.
func TestClientStreamingEcho(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		http.NewResponseController(w).Flush()
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				w.Write(buf[:n])
				http.NewResponseController(w).Flush()
			}
			if err != nil {
				return
			}
		}
	}), nil)
	cfg := DefaultClientConfig(65535)               // small announced windows ...
	cfg.StreamWindow, cfg.ConnWindow = 4<<20, 8<<20 // ... raised once data flows
	cc := dialClient(t, addr, cfg)
	s, err := cc.NewStream(t.Context(), Request{Method: "POST", Scheme: "https", Authority: "relay.test", Path: "/echo",
		Header: []HeaderField{{Name: "content-type", Value: "application/octet-stream"}}})
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := s.Response(t.Context()); err != nil || resp.Status != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	const total = 500 * 50_000
	sum := sha256.New()
	go func() {
		chunk := make([]byte, 50_000)
		for sent := 0; sent < total; sent += len(chunk) {
			for i := range chunk {
				chunk[i] = byte(sent + i)
			}
			sum.Write(chunk)
			if _, err := s.WritePadded(chunk, 1+sent%MaxPad); err != nil {
				t.Error(err)
				return
			}
		}
		s.CloseWrite()
	}()
	got := sha256.New()
	n, err := io.Copy(got, s)
	if err != nil || n != total {
		t.Fatalf("echoed %d bytes, %v", n, err)
	}
	if !bytes.Equal(got.Sum(nil), sum.Sum(nil)) {
		t.Fatal("echo differs")
	}
	if err := cc.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestClientConcurrentStreams(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytes.Repeat([]byte(r.URL.Path), 20000))
	}), func(s *http.Server) { s.HTTP2.MaxConcurrentStreams = 4 })
	cc := dialClient(t, addr, DefaultClientConfig(1<<20))
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			path := fmt.Sprintf("/%02d", i)
			s, err := cc.NewStream(t.Context(), get(path))
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			body, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(body, bytes.Repeat([]byte(path), 20000)) {
				t.Errorf("%s: %d bytes, %v", path, len(body), err)
			}
		})
	}
	wg.Wait()
}

func TestClientServerReset(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler) // the server resets the stream
	}), func(s *http.Server) { s.ErrorLog = nil })
	cc := dialClient(t, addr, DefaultClientConfig(1<<20))
	s, err := cc.NewStream(t.Context(), get("/"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Response(t.Context()); err == nil {
		t.Fatal("a reset stream gave a response")
	}
	// The connection survives.
	s2, err := cc.NewStream(t.Context(), get("/"))
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}

func TestClientGoAway(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "x")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	cc := dialClient(t, server.Listener.Addr().String(), DefaultClientConfig(1<<20))
	s, err := cc.NewStream(t.Context(), get("/"))
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(s)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go server.Config.Shutdown(ctx) // GOAWAY
	select {
	case <-cc.Done():
	case <-ctx.Done():
		t.Fatal("the connection did not end after GOAWAY and close")
	}
	if _, err := cc.NewStream(t.Context(), get("/")); err == nil {
		t.Fatal("a new stream after GOAWAY")
	}
}

// TestClientFirstFlight: the preface, SETTINGS, WINDOW_UPDATE and the first HEADERS leave in one write, in that
// order, with the configured settings.
func TestClientFirstFlight(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	cc := NewClientConn(client, ClientConfig{
		Settings:         []Setting{{SettingHeaderTableSize, 65536}, {SettingEnablePush, 0}, {SettingInitialWindowSize, 6291456}, {SettingMaxHeaderListSize, 262144}},
		ConnWindowUpdate: 15663105,
	})
	defer cc.Close()
	writes := make(chan []byte, 4)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := server.Read(buf)
			if err != nil {
				return
			}
			writes <- bytes.Clone(buf[:n])
		}
	}()
	go cc.NewStream(context.Background(), Request{Method: "GET", Scheme: "https", Authority: "a.test", Path: "/", EndStream: true, Pad: 10})
	first := <-writes
	if !strings.HasPrefix(string(first), ClientPreface) {
		t.Fatal("no preface")
	}
	fr := NewFrameReader(bytes.NewReader(first[len(ClientPreface):]), DefaultMaxFrameSize)
	var kinds []string
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		switch f.Type {
		case FrameSettings:
			settings, _ := f.Settings()
			kinds = append(kinds, fmt.Sprint("SETTINGS", settings))
		case FrameWindowUpdate:
			kinds = append(kinds, fmt.Sprint("WINDOW_UPDATE ", f.WindowIncrement()))
		case FrameHeaders:
			kinds = append(kinds, fmt.Sprint("HEADERS padded ", f.Padded))
		}
	}
	want := "[SETTINGS[{1 65536} {2 0} {4 6291456} {6 262144}] WINDOW_UPDATE 15663105 HEADERS padded 10]"
	if fmt.Sprint(kinds) != want {
		t.Fatalf("first flight %v\nwant %s", kinds, want)
	}
}

// TestRoundTrip drives h2lite through net/http's client API, as the enrollment client, the speed test and DoH do.
func TestRoundTrip(t *testing.T) {
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "%s %s %s %d %s", r.Method, r.URL.RequestURI(), r.Header.Get("X-A"), r.ContentLength, body)
	}), nil)
	cc := dialClient(t, addr, DefaultClientConfig(1<<20))
	client := &http.Client{Transport: cc}
	resp, err := client.Post("https://relay.test/p?q=1", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain" || string(body) != "POST /p?q=1  7 payload" {
		t.Fatalf("%d %v %q", resp.StatusCode, resp.Header, body)
	}
	request, _ := http.NewRequest("GET", "https://relay.test/", nil)
	request.Header.Set("X-A", "b")
	resp, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "GET / b 0 " {
		t.Fatalf("%q", body)
	}
	// A cancelled request ends its stream, not the connection.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	request, _ = http.NewRequestWithContext(ctx, "GET", "https://relay.test/", nil)
	if _, err := client.Do(request); err == nil {
		t.Fatal("a cancelled request succeeded")
	}
	if _, err := client.Get("https://relay.test/again"); err != nil {
		t.Fatal(err)
	}
}

// TestClientNoZeroWindowUpdate: a server that fills the stream's receive window exactly, while the client has not
// read yet, gets no WINDOW_UPDATE of 0 (which it must answer with a stream PROTOCOL_ERROR, RFC 9113 §6.9): the
// client credits each unpadded DATA frame's zero padding, and with the window used up that once sent increment 0.
// This was TestClientStreamingEcho's flake under load.
func TestClientNoZeroWindowUpdate(t *testing.T) {
	const window = 65535
	addr := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write(bytes.Repeat([]byte{'x'}, window)) // exactly the client's stream window
		http.NewResponseController(w).Flush()
		buf := make([]byte, 16)
		n, _ := r.Body.Read(buf)
		w.Write(buf[:n])
	}), nil)
	cfg := DefaultClientConfig(window)
	cfg.StreamWindow, cfg.ConnWindow = window, 8<<20 // no raise of the stream window
	cc := dialClient(t, addr, cfg)
	s, err := cc.NewStream(t.Context(), Request{Method: "POST", Scheme: "https", Authority: "relay.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := s.Response(t.Context()); err != nil || resp.Status != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	time.Sleep(200 * time.Millisecond) // every DATA frame arrives (the window is used up) before the client reads
	if _, err := s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	s.CloseWrite()
	got, err := io.ReadAll(s)
	if err != nil || len(got) != window+4 || string(got[window:]) != "ping" {
		t.Fatalf("read %d bytes, %v", len(got), err)
	}
}
