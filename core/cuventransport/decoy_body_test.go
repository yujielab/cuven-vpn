package cuventransport

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The decoy proxy reads each body, up to its limit, into memory taken from
// the budget before the origin sees the request; a body over the limit gets
// 413 and one that does not fit the budget 503. The budget gets each chunk
// back once the origin has read it, and the rest when the request ends.
func TestDecoyHoldsBodies(t *testing.T) {
	const limit = 3 * decoyBodyChunk
	budget := &bodyBudget{limit: 4 * decoyBodyChunk}
	type seen struct {
		length int64
		body   string
	}
	var mu sync.Mutex
	var got []seen
	entered := make(chan struct{})
	var release chan struct{}
	// The origin waits on release where the Hold header says: before it
	// reads the body ("unread"), after its first chunk ("partial", and then
	// it reads no more), or after all of it ("read").
	h := holdBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wait := func() {
			entered <- struct{}{}
			<-release
		}
		hold := r.Header.Get("Hold")
		switch hold {
		case "unread":
			wait()
		case "partial":
			if _, err := io.ReadFull(r.Body, make([]byte, decoyBodyChunk)); err != nil {
				t.Error(err)
			}
			wait()
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		got = append(got, seen{r.ContentLength, string(body)})
		mu.Unlock()
		if hold == "read" {
			wait()
		}
	}), limit, budget)
	serve := func(body io.Reader, length int64, hold string) int {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/", body)
		request.ContentLength = length
		if hold != "" {
			request.Header.Set("Hold", hold)
		}
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, request)
		return recorder.Code
	}
	// held starts a request with a body of size whose origin waits as hold
	// says; the returned function lets it finish and returns its status.
	held := func(size int, hold string) func() int {
		t.Helper()
		release = make(chan struct{})
		done := make(chan int)
		go func() {
			done <- serve(io.NopCloser(strings.NewReader(strings.Repeat("h", size))), -1, hold)
		}()
		<-entered
		return func() int {
			close(release)
			return <-done
		}
	}
	last := func() seen {
		mu.Lock()
		defer mu.Unlock()
		if len(got) == 0 {
			return seen{length: -2}
		}
		return got[len(got)-1]
	}
	for _, test := range []struct {
		name   string
		size   int
		length int64
		status int
	}{
		{"small, unknown length", 100, -1, http.StatusOK},
		{"small, declared", 100, 100, http.StatusOK},
		{"at the limit", limit, -1, http.StatusOK},
		{"over the limit", limit + 1, -1, http.StatusRequestEntityTooLarge},
		{"declared over the limit", limit + 1, limit + 1, http.StatusRequestEntityTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := len(got)
			body := strings.Repeat("b", test.size)
			if status := serve(io.NopCloser(strings.NewReader(body)), test.length, ""); status != test.status {
				t.Fatalf("HTTP %d", status)
			}
			if test.status == http.StatusOK {
				if s := last(); s.length != int64(test.size) || s.body != body {
					t.Fatalf("the origin saw %d bytes, Content-Length %d", len(s.body), s.length)
				}
			} else if len(got) != before {
				t.Fatal("the origin saw a body over the limit")
			}
			if held := budget.held.Load(); held != 0 {
				t.Fatalf("%d bytes still held", held)
			}
		})
	}
	// An empty body takes nothing, also one of unknown length.
	if status := serve(http.NoBody, 0, ""); status != http.StatusOK || last().length != 0 {
		t.Fatalf("empty body: HTTP %d, Content-Length %d", status, last().length)
	}
	if status := serve(io.NopCloser(strings.NewReader("")), -1, ""); status != http.StatusOK || last().length != 0 {
		t.Fatalf("empty body of unknown length: HTTP %d, Content-Length %d", status, last().length)
	}
	threeChunks := func() io.Reader { return io.NopCloser(strings.NewReader(strings.Repeat("o", 2*decoyBodyChunk+1))) }
	// One body that a waiting origin request has not read (two chunks)
	// leaves room for two more chunks: a three-chunk body gets 503.
	finish := held(decoyBodyChunk+1, "unread")
	if n := budget.held.Load(); n != 2*decoyBodyChunk {
		t.Fatalf("%d bytes held for a two-chunk body", n)
	}
	if status := serve(threeChunks(), -1, ""); status != http.StatusServiceUnavailable {
		t.Fatalf("over the budget: HTTP %d", status)
	}
	if status := serve(io.NopCloser(strings.NewReader("fits")), -1, ""); status != http.StatusOK {
		t.Fatalf("within the budget: HTTP %d", status)
	}
	if status := finish(); status != http.StatusOK {
		t.Fatalf("held request: HTTP %d", status)
	}
	if n := budget.held.Load(); n != 0 {
		t.Fatalf("%d bytes still held", n)
	}
	// An origin that read the first chunk of two gave it back; the second
	// comes back when the request ends unread.
	finish = held(decoyBodyChunk+1, "partial")
	if n := budget.held.Load(); n != decoyBodyChunk {
		t.Fatalf("%d bytes held for the unread chunk", n)
	}
	if status := finish(); status != http.StatusOK {
		t.Fatalf("partly read request: HTTP %d", status)
	}
	if n := budget.held.Load(); n != 0 {
		t.Fatalf("%d bytes still held", n)
	}
	// An origin that read its whole body holds nothing while its response
	// waits: a three-chunk body fits.
	finish = held(decoyBodyChunk+1, "read")
	if n := budget.held.Load(); n != 0 {
		t.Fatalf("%d bytes held for a body the origin read", n)
	}
	if status := serve(threeChunks(), -1, ""); status != http.StatusOK {
		t.Fatalf("after the origin read the held body: HTTP %d", status)
	}
	if status := finish(); status != http.StatusOK {
		t.Fatalf("read request: HTTP %d", status)
	}
	if n := budget.held.Load(); n != 0 {
		t.Fatalf("%d bytes still held", n)
	}
}

// Through the real reverse proxy, a body comes back to the budget once the
// origin has read it, while the origin's response is still pending (the
// proxy does not pass its transport's Close on to the body).
func TestDecoyProxyReturnsReadBodies(t *testing.T) {
	received, release := make(chan int, 1), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- len(body)
		<-release
		w.Write([]byte("ok"))
	}))
	defer origin.Close()
	defer close(release)
	proxy, err := newDecoyProxy(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	budget := &bodyBudget{limit: 4 * decoyBodyChunk}
	h := holdBodies(proxy, decoyBodyLimit, budget)
	const size = 2*decoyBodyChunk + 1
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		request := httptest.NewRequest(http.MethodPost, "/upload", io.NopCloser(strings.NewReader(strings.Repeat("p", size))))
		request.ContentLength = -1
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, request)
		done <- recorder
	}()
	if n := <-received; n != size {
		t.Fatalf("the origin received %d bytes", n)
	}
	for deadline := time.Now().Add(2 * time.Second); budget.held.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes held for a body the origin read", budget.held.Load())
		}
	}
	release <- struct{}{}
	if recorder := <-done; recorder.Code != http.StatusOK || recorder.Body.String() != "ok" {
		t.Fatalf("HTTP %d %q", recorder.Code, recorder.Body.String())
	}
	if n := budget.held.Load(); n != 0 {
		t.Fatalf("%d bytes still held", n)
	}
}

// countingReader counts what the client sent of a request body.
type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// heapInUse returns the live heap after two collections (the second frees
// what sync.Pool's victim cache kept).
func heapInUse() int64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}

// Unauthenticated connections pushing request bodies at a decoy whose origin
// stalls hold no more than the decoy's body budget: eight connections of 16
// streams, each with a 768 KiB body, at an origin that never finishes the TLS
// handshake. While the proxy waited for the origin with the bodies unread,
// each connection buffered its whole 8 MiB window, 64 MiB here and 4 GiB for
// the port's 512 connections.
func TestTCPDecoyStalledOriginMemory(t *testing.T) {
	saved := decoyBodyBudget
	decoyBodyBudget = 4 << 20
	t.Cleanup(func() { decoyBodyBudget = saved })
	// The origin takes TCP connections and never answers: the proxy waits
	// for its TLS handshake (5 s).
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var stalledMu sync.Mutex
	var stalled []net.Conn
	go func() {
		for {
			conn, err := origin.Accept()
			if err != nil {
				return
			}
			stalledMu.Lock()
			stalled = append(stalled, conn)
			stalledMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		origin.Close()
		stalledMu.Lock()
		defer stalledMu.Unlock()
		for _, conn := range stalled {
			conn.Close()
		}
	})
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{DecoyURL: "https://" + origin.Addr().String()})
	const connections = 8
	var clients []*tcpClient
	for range connections {
		clients = append(clients, f.dialTCP(t))
	}
	time.Sleep(100 * time.Millisecond) // The relay's SETTINGS and window arrive.
	before := heapInUse()
	body := make([]byte, 768<<10)
	var pushed atomic.Int64
	for _, client := range clients {
		for range decoyMaxStreams {
			request := &http.Request{
				Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "relay.test", Path: "/upload"},
				Host: "relay.test", Header: http.Header{}, ContentLength: -1,
				Body: io.NopCloser(countingReader{bytes.NewReader(body), &pushed}),
			}
			go func() {
				if response, err := client.http.RoundTrip(request.WithContext(t.Context())); err == nil {
					response.Body.Close()
				}
			}()
		}
	}
	// Wait until the clients cannot push more, well within the 5 s the
	// proxy waits for the origin.
	deadline := time.Now().Add(3 * time.Second)
	for last := int64(-1); time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		if now := pushed.Load(); now > 0 && now == last {
			break
		} else {
			last = now
		}
	}
	held := heapInUse() - before
	// The budget, plus about 1.2 MiB per connection of frame and TLS buffers
	// at both ends (the client runs in this process), which do not depend
	// on the bodies.
	bound := decoyBodyBudget + connections*2<<20
	t.Logf("clients pushed %d MiB; the heap grew by %.1f MiB (bound %d MiB)", pushed.Load()>>20, float64(held)/(1<<20), bound>>20)
	if held > bound {
		t.Fatalf("%d unauthenticated connections hold %.1f MiB, over the bound of %d MiB", connections, float64(held)/(1<<20), bound>>20)
	}
}

// A request that arrived in 0-RTT data reaches the origin with Early-Data: 1 (RFC 8470), as the persona reference
// forwards it; a client's own Early-Data header passes unchanged (§5.2: an intermediary does not remove it).
func TestDecoyProxyEarlyData(t *testing.T) {
	seen := make(chan string, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- strings.Join(r.Header.Values("Early-Data"), ",")
	}))
	defer origin.Close()
	proxy, err := newDecoyProxy(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		handshakeComplete bool
		clientHeader      string
		want              string
	}{
		{false, "", "1"},
		{false, "1", "1"},
		{true, "", ""},
		{true, "1", "1"},
	} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.TLS = &tls.ConnectionState{HandshakeComplete: test.handshakeComplete}
		if test.clientHeader != "" {
			request.Header.Set("Early-Data", test.clientHeader)
		}
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, request)
		if got := <-seen; got != test.want || recorder.Code != http.StatusOK {
			t.Fatalf("handshake complete %t, client header %q: origin saw %q, HTTP %d", test.handshakeComplete,
				test.clientHeader, got, recorder.Code)
		}
	}
}

// Rome's own header fields never reach the decoy origin (ROME-v1 §10.1), like Cuven's and the authorization.
func TestDecoyProxyStripsRomeHeaders(t *testing.T) {
	seen := make(chan http.Header, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone() }))
	defer origin.Close()
	proxy, err := newDecoyProxy(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.TLS = &tls.ConnectionState{HandshakeComplete: true}
	for _, name := range []string{"Rome-Session", "rome-resume", "Rome-Flow", "rome-pad", "Rome-Future"} {
		request.Header.Set(name, "?1")
	}
	request.Header.Set("Romeo", "kept")
	proxy.ServeHTTP(httptest.NewRecorder(), request)
	got := <-seen
	for name := range got {
		if strings.HasPrefix(strings.ToLower(name), "rome-") {
			t.Errorf("the origin saw %s", name)
		}
	}
	if got.Get("Romeo") != "kept" {
		t.Error("a field that only starts like Rome's was removed")
	}
}
