package doh

// Regression tests from the adversarial review of the dns track (findings 1 and 2).

import (
	"context"
	"golang.org/x/net/http2/hpack"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestEarlyAnswerEndsTheWriter(t *testing.T) {
	client, server := net.Pipe()
	var dataFrames atomic.Int64
	go func() {
		preface := make([]byte, len(clientPreface))
		io.ReadFull(server, preface)
		go server.Write(frame(frameSettings, 0, 0, appendSetting(nil, settingInitialWindowSize, 0)))
		var head [frameHeaderLen]byte
		for {
			if _, err := io.ReadFull(server, head[:]); err != nil {
				return
			}
			n := int64(head[0])<<16 | int64(head[1])<<8 | int64(head[2])
			io.CopyN(io.Discard, server, n)
			switch head[3] {
			case frameHeaders:
				go server.Write(frame(frameHeaders, flagEndHeaders|flagEndStream, 1, headerBlock(":status", "400")))
			case frameData:
				dataFrames.Add(1)
			}
		}
	}()
	s, err := NewSession(client, "dns.test", "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // let SETTINGS land
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	res := make(chan error, 1)
	go func() { _, err := s.Exchange(ctx, query(1, 40), nil); res <- err }()
	select {
	case err := <-res:
		t.Logf("exchange err: %v", err)
	case <-time.After(3 * time.Second):
		t.Errorf("Exchange did not return 2s after its 1s timeout")
	}
	t.Logf("DATA frames sent: %d", dataFrames.Load())
	if dataFrames.Load() > 10 {
		t.Errorf("writer spins writing empty DATA frames: %d", dataFrames.Load())
	}
}
func TestStartNeverBlocks(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		// Read exactly the preface + SETTINGS + WINDOW_UPDATE, then stop reading: writes stall.
		io.CopyN(io.Discard, server, int64(len(clientPreface)+9+24+9+4))
	}()
	s, err := NewSession(client, "dns.test", "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	q := query(1, 40)
	delivered := make(chan error, 1000)
	started := 0
	for i := 0; i < 200; i++ {
		ok := make(chan error, 1)
		go func() { ok <- s.Start(q, nil, 50*time.Millisecond, func(_ []byte, err error) { delivered <- err }) }()
		select {
		case err := <-ok:
			if err == nil {
				started++
			}
		case <-time.After(time.Second):
			t.Fatalf("Start blocked (started %d, delivered %d)", started, len(delivered))
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("started %d delivered %d", started, len(delivered))
}

// TestHeaderTableSizeZero (the lead's review): a server allowing an HPACK dynamic table of 0 must be able to decode
// every request header block with a decoder held to that size.
func TestHeaderTableSizeZero(t *testing.T) {
	client, server := net.Pipe()
	blocks := make(chan []byte, 4)
	go func() {
		preface := make([]byte, len(clientPreface))
		if _, err := io.ReadFull(server, preface); err != nil {
			return
		}
		go server.Write(frame(frameSettings, 0, 0, appendSetting(nil, settingHeaderTableSize, 0)))
		var head [frameHeaderLen]byte
		for {
			if _, err := io.ReadFull(server, head[:]); err != nil {
				return
			}
			p := make([]byte, int(head[0])<<16|int(head[1])<<8|int(head[2]))
			if _, err := io.ReadFull(server, p); err != nil {
				return
			}
			if head[3] == frameHeaders {
				blocks <- p
			}
		}
	}()
	s, err := NewSession(client, "dns.test", "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	time.Sleep(50 * time.Millisecond) // SETTINGS applied
	dec := hpack.NewDecoder(0, nil)
	for i := range 3 {
		_ = s.Start(query(uint16(i), 40), nil, time.Second, func([]byte, error) {})
		select {
		case b := <-blocks:
			if _, err := dec.DecodeFull(b); err != nil {
				t.Fatalf("block %d does not decode with a 0-size table: %v", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no request")
		}
	}
}

// TestSharedBudget (the lead's review): answers in flight on every session sharing a Budget stay within it; an
// answer that would pass it fails, and every byte is given back.
func TestSharedBudget(t *testing.T) {
	b := NewBudget(100)
	// Each server answers HEADERS and 60 body bytes, and never ends the stream: the bytes stay in flight.
	open := func() *Session {
		client, server := net.Pipe()
		go func() {
			preface := make([]byte, len(clientPreface))
			if _, err := io.ReadFull(server, preface); err != nil {
				return
			}
			var head [frameHeaderLen]byte
			for {
				if _, err := io.ReadFull(server, head[:]); err != nil {
					return
				}
				p := make([]byte, int(head[0])<<16|int(head[1])<<8|int(head[2]))
				if _, err := io.ReadFull(server, p); err != nil {
					return
				}
				if head[3] == frameHeaders {
					block := headerBlock(":status", "200", "content-type", "application/dns-message")
					go server.Write(append(frame(frameHeaders, flagEndHeaders, 1, block), frame(frameData, 0, 1, make([]byte, 60))...))
				}
			}
		}()
		s, err := newSession(client, "dns.test", "/dns-query", b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s1, s2 := open(), open()
	first, second := make(chan error, 1), make(chan error, 1)
	_ = s1.Start(query(1, 40), nil, 2*time.Second, func(_ []byte, err error) { first <- err })
	deadline := time.Now().Add(time.Second)
	for b.Used() != 60 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b.Used() != 60 {
		t.Fatalf("first session holds %d bytes", b.Used())
	}
	_ = s2.Start(query(2, 40), nil, 2*time.Second, func(_ []byte, err error) { second <- err })
	select {
	case err := <-second:
		if err != errTooLarge {
			t.Fatalf("second session: %v, want errTooLarge", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the second session was not refused while the first held the budget")
	}
	s1.Close()
	s2.Close()
	<-first
	if b.Used() != 0 {
		t.Fatalf("%d bytes never given back", b.Used())
	}
}
