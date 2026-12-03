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

	"golang.org/x/net/http2"
)

// relaySettings is a reference-like opening: small announced windows, raised for authorized streams.
var relaySettings = ServerConfig{
	Settings: []Setting{
		{SettingMaxFrameSize, 1 << 20}, {SettingMaxConcurrentStreams, 16}, {SettingMaxHeaderListSize, 16704},
		{SettingHeaderTableSize, 4096}, {SettingInitialWindowSize, 1 << 20}, {SettingNoRFC7540Priorities, 1},
	},
	ConnWindowUpdate: 1<<20 - 65535,
}

// startH2liteServer serves handler with h2lite behind TLS (h2 only) and returns its address.
func startH2liteServer(t *testing.T, cfg ServerConfig, handler http.Handler) string {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) { ServeConn(c, cfg, handler) },
	}
	server.TLS = &tls.Config{NextProtos: []string{"h2"}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func xnetClient(t *testing.T, addr string) *http.Client {
	t.Helper()
	return &http.Client{Transport: &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 20 * time.Second}
}

func TestServerWithXNetClient(t *testing.T) {
	addr := startH2liteServer(t, relaySettings, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Method", r.Method)
			w.Write(body)
		case "/big":
			w.Write(bytes.Repeat([]byte("0123456789"), 300_000))
		case "/status":
			w.WriteHeader(http.StatusTeapot)
		default:
			fmt.Fprintf(w, "%s %s %s %d", r.Host, r.URL.RequestURI(), r.Header.Get("X-A"), r.ContentLength)
		}
	}))
	client := xnetClient(t, addr)
	request, _ := http.NewRequest("GET", "https://"+addr+"/p?q=1", nil)
	request.Host = "relay.test"
	request.Header.Set("X-A", "b")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(body) != "relay.test /p?q=1 b -1" || response.Header.Get("Content-Length") == "" ||
		response.Header.Get("Date") == "" || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("%d %q %v", response.StatusCode, body, response.Header)
	}
	payload := bytes.Repeat([]byte("x"), 5<<20) // past the 1 MiB windows
	response, err = client.Post("https://"+addr+"/echo", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if !bytes.Equal(body, payload) || response.Header.Get("X-Method") != "POST" {
		t.Fatalf("echo of %d bytes returned %d", len(payload), len(body))
	}
	response, err = client.Get("https://" + addr + "/big")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	response.Body.Close()
	if len(body) != 3_000_000 || response.Header.Get("Content-Length") != "" {
		t.Fatalf("big: %d bytes, content-length %q", len(body), response.Header.Get("Content-Length"))
	}
	response, err = client.Get("https://" + addr + "/status")
	if err != nil || response.StatusCode != http.StatusTeapot {
		t.Fatalf("status: %v %v", response, err)
	}
	response.Body.Close()
}

// TestServerOpeningAndRaise: the server announces exactly its configured SETTINGS and WINDOW_UPDATE; after
// RaiseReceiveWindow the client may send up to the raised windows.
func TestServerOpeningAndRaise(t *testing.T) {
	raised := make(chan struct{})
	addr := startH2liteServer(t, relaySettings, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(ResponseWriter).RaiseReceiveWindow(8<<20, 8<<20)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		close(raised)
		io.Copy(io.Discard, r.Body)
	}))
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte(ClientPreface))
	framer := http2.NewFramer(conn, conn)
	framer.WriteSettings()
	fr := NewFrameReader(conn, 1<<20)
	var got []string
	for len(got) < 2 {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f.Type {
		case FrameSettings:
			if !f.Has(FlagAck) {
				settings, _ := f.Settings()
				got = append(got, fmt.Sprint(settings))
			}
		case FrameWindowUpdate:
			got = append(got, fmt.Sprint("WU ", f.StreamID, " ", f.WindowIncrement()))
		}
	}
	want := []string{fmt.Sprint(relaySettings.Settings), fmt.Sprint("WU 0 ", relaySettings.ConnWindowUpdate)}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("opening %v, want %v", got, want)
	}
	var block bytes.Buffer
	enc := NewEncoder(4096)
	block.Write(enc.AppendBlock(nil, []HeaderField{{":method", "POST", false}, {":scheme", "https", false}, {":authority", "a", false}, {":path", "/", false}}))
	framer.WriteSettingsAck()
	framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true})
	<-raised
	// Collect the raise.
	var streamRaise, connRaise uint32
	deadline := time.Now().Add(3 * time.Second)
	conn.SetReadDeadline(deadline)
	for streamRaise == 0 || connRaise == 0 {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("no raise: %v", err)
		}
		if f.Type == FrameWindowUpdate {
			if f.StreamID == 1 {
				streamRaise = f.WindowIncrement()
			} else {
				connRaise = f.WindowIncrement()
			}
		}
	}
	if streamRaise != 8<<20-1<<20 || connRaise != 8<<20-1<<20 {
		t.Fatalf("raise %d / %d", streamRaise, connRaise)
	}
}

// TestServerWithH2liteClient: the carrier's own client against the relay server, streaming both ways past the
// windows, with the raise.
func TestServerWithH2liteClient(t *testing.T) {
	addr := startH2liteServer(t, relaySettings, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(ResponseWriter).RaiseReceiveWindow(8<<20, 8<<20)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	cc := dialClient(t, addr, DefaultClientConfig(8<<20))
	s, err := cc.NewStream(t.Context(), Request{Method: "POST", Scheme: "https", Authority: "relay.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.Response(t.Context()); err != nil || r.Status != 200 {
		t.Fatalf("%v %v", r, err)
	}
	const total = 200 * 64_000
	sum := sha256.New()
	go func() {
		chunk := make([]byte, 64_000)
		for i := range 200 {
			for j := range chunk {
				chunk[j] = byte(i + j)
			}
			sum.Write(chunk)
			if _, err := s.Write(chunk); err != nil {
				t.Error(err)
				return
			}
		}
		s.CloseWrite()
	}()
	got := sha256.New()
	if n, err := io.Copy(got, s); err != nil || n != total {
		t.Fatalf("%d bytes, %v", n, err)
	}
	if !bytes.Equal(sum.Sum(nil), got.Sum(nil)) {
		t.Fatal("echo differs")
	}
}

func TestServerStreamLimitAndPanics(t *testing.T) {
	cfg := relaySettings
	cfg.Settings = []Setting{{SettingMaxConcurrentStreams, 2}, {SettingInitialWindowSize, 1 << 20}}
	release := make(chan struct{})
	addr := startH2liteServer(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panic":
			panic(http.ErrAbortHandler)
		case "/hold":
			<-release
		}
		io.WriteString(w, "ok")
	}))
	client := xnetClient(t, addr)
	if _, err := client.Get("https://" + addr + "/panic"); err == nil {
		t.Fatal("a panicking handler gave a response")
	}
	var wg sync.WaitGroup
	for range 6 { // more than the limit: x/net queues them, and they all complete once released
		wg.Go(func() {
			response, err := client.Get("https://" + addr + "/hold")
			if err != nil {
				t.Error(err)
				return
			}
			io.ReadAll(response.Body)
			response.Body.Close()
		})
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
}

func TestServerIdleTimeout(t *testing.T) {
	cfg := relaySettings
	cfg.IdleTimeout = 300 * time.Millisecond
	addr := startH2liteServer(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte(ClientPreface))
	conn.Write(AppendSettings(nil, nil))
	start := time.Now()
	conn.SetReadDeadline(start.Add(5 * time.Second))
	io.Copy(io.Discard, conn)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("idle connection closed after %v", elapsed)
	}
}

// FuzzServerAgainstClient feeds a hostile client's bytes after the preface; the server must neither panic nor hang.
func FuzzServerAgainstClient(f *testing.F) {
	enc := NewEncoder(4096)
	block := enc.AppendBlock(nil, []HeaderField{{":method", "GET", false}, {":scheme", "https", false}, {":authority", "a", false}, {":path", "/", false}})
	f.Add(append(AppendSettings(nil, nil), AppendHeaders(nil, 1, block, true, 0, 16384)...))
	f.Add(append(AppendSettings(nil, nil), AppendData(nil, 3, []byte("x"), true, 4)...))
	f.Fuzz(func(t *testing.T, script []byte) {
		client, server := net.Pipe()
		cfg := relaySettings
		cfg.IdleTimeout = 50 * time.Millisecond
		cfg.PrefaceTimeout = 50 * time.Millisecond
		done := make(chan struct{})
		go func() {
			ServeConn(server, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				io.WriteString(w, "ok")
			}))
			close(done)
		}()
		go io.Copy(io.Discard, client)
		client.Write([]byte(ClientPreface))
		client.Write(script)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			client.Close()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("the server did not end after its client closed")
			}
		}
		client.Close()
	})
}

var (
	_ = context.Background
	_ = strings.Repeat
)

// TestServerWriteTimeout: a client that never opens its window cannot hold a handler past WriteTimeout.
func TestServerWriteTimeout(t *testing.T) {
	cfg := relaySettings
	cfg.WriteTimeout = 300 * time.Millisecond
	returned := make(chan error, 1)
	addr := startH2liteServer(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := w.Write(make([]byte, 1<<20)) // far more than the client's window
		if err == nil {
			_, err = w.Write(make([]byte, 1<<20))
		}
		returned <- err
	}))
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	block := NewEncoder(4096).AppendBlock(nil, []HeaderField{{":method", "GET", false}, {":scheme", "https", false}, {":authority", "a", false}, {":path", "/", false}})
	flight := append([]byte(ClientPreface), AppendSettings(nil, []Setting{{SettingInitialWindowSize, 100}})...)
	conn.Write(AppendHeaders(flight, 1, block, true, 0, DefaultMaxFrameSize))
	go io.Copy(io.Discard, conn) // reads, but never sends WINDOW_UPDATE
	select {
	case err := <-returned:
		if err == nil {
			t.Fatal("writes past a closed window succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handler was held past WriteTimeout")
	}
}
