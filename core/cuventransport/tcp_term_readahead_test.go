package cuventransport

import (
	"bytes"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// TestTCPTermReadAhead: with -tcp-termination-readahead the upload is read through patch 44's read-ahead; many small
// writes (one DATA frame each, as the product client writes one TCP segment per frame) reach the destination intact
// and in order, and FIN still carries.
func TestTCPTermReadAhead(t *testing.T) {
	was := TCPTermReadAhead.Load()
	TCPTermReadAhead.Store(true)
	t.Cleanup(func() { TCPTermReadAhead.Store(was) })
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	client := newH3Client(t, f.mustDial(t))
	authorization, granted := trmSession(t, client, key, NegSetOf(NegTrm))
	if !granted {
		t.Fatal("trm not granted")
	}
	stream, status := connectTCP(t, client, echoServer(t), authorization)
	if status != http.StatusOK {
		t.Fatalf("CONNECT got %d", status)
	}
	var want bytes.Buffer
	segment := make([]byte, 1240)
	for i := range 400 {
		for j := range segment {
			segment[j] = byte(i + j)
		}
		want.Write(segment)
	}
	got := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(stream); got <- b }()
	for b := want.Bytes(); len(b) > 0; b = b[len(segment):] {
		if _, err := stream.Write(b[:len(segment)]); err != nil {
			t.Fatal(err)
		}
	}
	stream.Close() // FIN after the last frame: the echo closes, and the relay's FIN ends ReadAll
	if b := <-got; !bytes.Equal(b, want.Bytes()) {
		t.Fatalf("echoed %d bytes, want %d intact", len(b), want.Len())
	}
}

// TestTCPTermReadAheadCPULab (CUVEN_PERF=1) measures what the read-ahead saves: a 64 MiB upload in 1240-byte writes
// (the product client's one segment per DATA frame) through a trm stream to a sink, off and on alternated, n =
// CUVEN_PERF_RUNS (default 6) pairs. The process's CPU seconds per GB (client, relay and sink alike; only the relay's
// read path differs) and the sink's reads per MiB (one per destination write at most).
func TestTCPTermReadAheadCPULab(t *testing.T) {
	if os.Getenv("CUVEN_PERF") != "1" {
		t.Skip("set CUVEN_PERF=1")
	}
	runs := 6
	if n, err := strconv.Atoi(os.Getenv("CUVEN_PERF_RUNS")); err == nil && n > 0 {
		runs = n
	}
	was := TCPTermReadAhead.Load()
	t.Cleanup(func() { TCPTermReadAhead.Store(was) })
	key := bytes.Repeat([]byte{7}, KeySize)
	f := trmRelay(t, RelayConfig{Key: key})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type sunk struct{ bytes, reads int }
	results := make(chan sunk, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var s sunk
				buf := make([]byte, 256<<10)
				for {
					n, err := c.Read(buf)
					s.bytes += n
					if n > 0 {
						s.reads++
					}
					if err != nil {
						results <- s
						return
					}
				}
			}()
		}
	}()
	size, mbit := 64<<20, 0.0 // CUVEN_TERM_MBIT paces the writer (e.g. 20: the lab's ul20) and sends 8 MiB
	if v, err := strconv.ParseFloat(os.Getenv("CUVEN_TERM_MBIT"), 64); err == nil && v > 0 {
		size, mbit = 8<<20, v
	}
	segment := make([]byte, 1240)
	cpu := func() time.Duration {
		var ru syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
		return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	}
	samples := map[bool][]float64{}
	reads := map[bool][]float64{}
	for run := range 2 * runs {
		on := run%2 == 1
		TCPTermReadAhead.Store(on)
		// A session per run: a trm session without WireGuard traffic beside it does not outlive a paced run.
		client := newH3Client(t, f.mustDial(t))
		authorization, granted := trmSession(t, client, key, NegSetOf(NegTrm))
		if !granted {
			t.Fatal("trm not granted")
		}
		stream, status := connectTCP(t, client, ln.Addr().String(), authorization)
		if status != http.StatusOK {
			t.Fatalf("CONNECT got %d", status)
		}
		start, began := cpu(), time.Now()
		for sent := 0; sent < size; sent += len(segment) {
			if _, err := stream.Write(segment); err != nil {
				t.Fatal(err)
			}
			if mbit > 0 {
				if ahead := time.Duration(float64(sent+len(segment))*8/mbit/1e6*1e9) - time.Since(began); ahead > 0 {
					time.Sleep(ahead)
				}
			}
		}
		stream.Close()
		s := <-results
		used := cpu() - start
		if s.bytes < size {
			t.Fatalf("sink got %d of %d", s.bytes, size)
		}
		samples[on] = append(samples[on], used.Seconds()/(float64(s.bytes)/1e9))
		reads[on] = append(reads[on], float64(s.reads)/float64(s.bytes>>20))
		stream.CancelRead(0)
	}
	mean := func(v []float64) (m, half float64) {
		for _, x := range v {
			m += x
		}
		m /= float64(len(v))
		var ss float64
		for _, x := range v {
			ss += (x - m) * (x - m)
		}
		return m, 2.0 * math.Sqrt(ss/float64(len(v)-1)/float64(len(v)))
	}
	for _, on := range []bool{false, true} {
		m, h := mean(samples[on])
		r, _ := mean(reads[on])
		t.Logf("read-ahead %v: %.2f ± %.2f CPU-s/GB (process), %.0f sink reads/MiB, n=%d", on, m, h, r, len(samples[on]))
	}
}
