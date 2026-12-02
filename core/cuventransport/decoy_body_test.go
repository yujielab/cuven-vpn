package cuventransport

import (
	"bytes"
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
// 413 and one that does not fit the budget 503, and the budget comes back.
func TestDecoyHoldsBodies(t *testing.T) {
	const limit = 3 * decoyBodyChunk
	budget := &bodyBudget{limit: 4 * decoyBodyChunk}
	type seen struct {
		length int64
		body   string
	}
	var mu sync.Mutex
	var got []seen
	entered, release := make(chan struct{}), make(chan struct{})
	h := holdBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		got = append(got, seen{r.ContentLength, string(body)})
		mu.Unlock()
		if r.Header.Get("Hold") != "" {
			entered <- struct{}{}
			<-release
		}
	}), limit, budget)
	serve := func(body io.Reader, length int64, hold bool) int {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/", body)
		request.ContentLength = length
		if hold {
			request.Header.Set("Hold", "1")
		}
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, request)
		return recorder.Code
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
			if status := serve(io.NopCloser(strings.NewReader(body)), test.length, false); status != test.status {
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
	// An empty body takes nothing.
	if status := serve(http.NoBody, 0, false); status != http.StatusOK || last().length != 0 {
		t.Fatalf("empty body: HTTP %d, Content-Length %d", status, last().length)
	}
	// One body held by a waiting origin request (two chunks) leaves room
	// for two more chunks: a three-chunk body gets 503.
	done := make(chan int)
	go func() {
		done <- serve(io.NopCloser(strings.NewReader(strings.Repeat("h", decoyBodyChunk+1))), -1, true)
	}()
	<-entered
	if held := budget.held.Load(); held != 2*decoyBodyChunk {
		t.Fatalf("%d bytes held for a two-chunk body", held)
	}
	if status := serve(io.NopCloser(strings.NewReader(strings.Repeat("o", 2*decoyBodyChunk+1))), -1, false); status != http.StatusServiceUnavailable {
		t.Fatalf("over the budget: HTTP %d", status)
	}
	if status := serve(io.NopCloser(strings.NewReader("fits")), -1, false); status != http.StatusOK {
		t.Fatalf("within the budget: HTTP %d", status)
	}
	close(release)
	if status := <-done; status != http.StatusOK {
		t.Fatalf("held request: HTTP %d", status)
	}
	if held := budget.held.Load(); held != 0 {
		t.Fatalf("%d bytes still held", held)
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
