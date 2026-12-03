package doh

import (
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

func liveBytes() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}

// TestSessionMemory is part of DESIGN13 §3.4 oracle (e): one HTTP/2 session with 64 asynchronous exchanges in flight
// (the server never answers) holds its read and write goroutines, buffers and streams, and no goroutine per stream.
// TLS record buffers are not part of this figure (the session runs over a pipe here).
func TestSessionMemory(t *testing.T) {
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, server) }()
	defer server.Close()
	before := liveBytes()
	goroutines := runtime.NumGoroutine()
	s, err := NewSession(client, "dns.test", "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	q := query(1, 128)
	for range maxStreams {
		if err := s.Start(q, nil, time.Minute, func([]byte, error) {}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	used := int64(liveBytes()) - int64(before)
	extra := runtime.NumGoroutine() - goroutines
	t.Logf("session: %d KiB and %d goroutines with %d exchanges in flight", used>>10, extra, maxStreams)
	if extra > 2 {
		t.Errorf("%d goroutines for one session", extra)
	}
	if used > 192<<10 {
		t.Fatalf("session uses %d KiB, budget share 192 KiB", used>>10)
	}
}
