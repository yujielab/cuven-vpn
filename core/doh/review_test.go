package doh

// Regression tests from the adversarial review of the dns track (findings 1 and 2).

import (
	"context"
	"encoding/binary"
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

// TestSharedBudget (the lead's reviews): answers in flight on every session sharing a Budget stay within it; one
// session holds at most half of it, so a slow provider cannot starve the others; every byte is given back.
func TestSharedBudget(t *testing.T) {
	b := NewBudget(200)
	// Each server answers HEADERS and size body bytes, and never ends the stream: the bytes stay in flight.
	openOn := func(b *Budget, size int) *Session {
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
					id := binary.BigEndian.Uint32(head[5:]) & maxWindow
					block := headerBlock(":status", "200", "content-type", "application/dns-message")
					go server.Write(append(frame(frameHeaders, flagEndHeaders, id, block), frame(frameData, 0, id, make([]byte, size))...))
				}
			}
		}()
		s, err := newSession(client, "dns.test", "/dns-query", b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	open := func(size int) *Session { return openOn(b, size) }
	start := func(s *Session) chan error {
		ch := make(chan error, 1)
		_ = s.Start(query(1, 40), nil, 2*time.Second, func(_ []byte, err error) { ch <- err })
		return ch
	}
	waitUsed := func(n int) {
		deadline := time.Now().Add(time.Second)
		for b.Used() != n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if b.Used() != n {
			t.Fatalf("budget holds %d bytes, want %d", b.Used(), n)
		}
	}
	refused := func(ch chan error, what string) {
		select {
		case err := <-ch:
			if err != errTooLarge {
				t.Fatalf("%s: %v, want errTooLarge", what, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s was not refused", what)
		}
	}
	// One session cannot take more than half: 120 of 200 is refused although the budget is free.
	greedy := open(120)
	refused(start(greedy), "a session above half the budget")
	// Two sessions of 90 fit; a third of 30 would pass the shared 200.
	s1, s2, s3 := open(90), open(90), open(30)
	first, second := start(s1), start(s2)
	waitUsed(180)
	refused(start(s3), "a session past the shared budget")
	for _, s := range []*Session{greedy, s1, s2, s3} {
		s.Close()
	}
	<-first
	<-second
	if b.Used() != 0 {
		t.Fatalf("%d bytes never given back", b.Used())
	}

	// 分散解析 (the lead's review): two greedy presets share a child of half the budget, so together they hold at most
	// 100 and the primary is still answered with 90.
	presets := b.Child(100)
	p1, p2 := openOn(presets, 50), openOn(presets, 50)
	c1, c2 := start(p1), start(p2)
	waitUsed(100)
	p3 := openOn(presets, 10)
	refused(start(p3), "a third preset past the presets' half")
	primary := openOn(b, 90)
	answered := start(primary)
	waitUsed(190)
	select {
	case err := <-answered:
		t.Fatalf("the primary's stream ended: %v", err)
	default:
	}
	for _, s := range []*Session{p1, p2, p3, primary} {
		s.Close()
	}
	<-c1
	<-c2
	<-answered
	if b.Used() != 0 || presets.Used() != 0 {
		t.Fatalf("%d / %d bytes never given back", b.Used(), presets.Used())
	}
}

// TestUnsharedSessionFillsItsBudget (the lead's review): the half cap is for a shared budget; a session with its own
// budget accepts more than half of maxInFlightBytes.
func TestUnsharedSessionFillsItsBudget(t *testing.T) {
	client, server := net.Pipe()
	const streams, size = 12, 60000 // 720000 bytes > maxInFlightBytes/2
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
				id := binary.BigEndian.Uint32(head[5:]) & maxWindow
				block := headerBlock(":status", "200", "content-type", "application/dns-message")
				out := frame(frameHeaders, flagEndHeaders, id, block)
				for off := 0; off < size; off += defaultFrameSize {
					out = append(out, frame(frameData, 0, id, make([]byte, min(defaultFrameSize, size-off)))...)
				}
				go server.Write(out)
			}
		}
	}()
	s, err := NewSession(client, "dns.test", "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	errs := make(chan error, streams)
	for i := range streams {
		_ = s.Start(query(uint16(i+1), 40), nil, 5*time.Second, func(_ []byte, err error) { errs <- err })
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.budget.Used() < streams*size && time.Now().Before(deadline) {
		select {
		case err := <-errs:
			t.Fatalf("a stream ended early: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if s.budget.Used() != streams*size {
		t.Fatalf("own budget holds %d bytes, want %d", s.budget.Used(), streams*size)
	}
}
