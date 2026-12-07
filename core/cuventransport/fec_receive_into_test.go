package cuventransport

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// TestFECReceiveIntoMatchesReceive: a lossy stream with repairs, recorded from a live pair, replayed into two fresh
// receivers: Receive with the caller's dst rule (openFEC's former code) and ReceiveInto with the payload lying in
// dst, as the client opens it. Both yield the same messages in the same order, and the same one lands in dst.
func TestFECReceiveIntoMatchesReceive(t *testing.T) {
	a, b, ab, ba := newFECPair(0.05, 2*time.Millisecond)
	defer a.Close()
	defer b.Close()
	var mu sync.Mutex
	var recorded []fecItem
	ab.got = func([]byte) {}
	ba.got = func([]byte) {}
	ab.record = func(kind Kind, payload []byte) {
		mu.Lock()
		recorded = append(recorded, fecItem{kind: kind, payload: append([]byte(nil), payload...)})
		mu.Unlock()
	}
	msg := make([]byte, 1000)
	for i := range uint32(4000) {
		binary.BigEndian.PutUint32(msg, i)
		a.Send(msg)
		if i%4 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	stream := recorded
	mu.Unlock()
	repairs := 0
	for _, it := range stream {
		if it.kind == Repair {
			repairs++
		}
	}
	if repairs == 0 {
		t.Fatal("no repairs recorded")
	}
	type step struct {
		n    int
		got  bool
		dst  []byte
		rest [][]byte
	}
	replay := func(into bool) []step {
		defer func(v bool) { FECReceiveInto = v }(FECReceiveInto)
		FECReceiveInto = into
		link := &fecLink{} // the receiver's own sends (reports, NACKs) go nowhere
		link.full.Store(true)
		r := NewFECSession(link, nil, nil, false)
		defer r.Close()
		var steps []step
		dst := make([]byte, MaxPayloadSize)
		for _, it := range stream {
			var s step
			// The payload lies in dst, as the client opens envelopes into it.
			payload := dst[:copy(dst, it.payload)]
			s.n, s.got, _ = r.ReceiveInto(it.kind, payload, dst, func(m []byte) { s.rest = append(s.rest, append([]byte(nil), m...)) })
			if s.got {
				s.dst = append([]byte(nil), dst[:s.n]...)
			}
			steps = append(steps, s)
		}
		return steps
	}
	want, got := replay(false), replay(true)
	recovered := 0
	for i := range want {
		w, g := want[i], got[i]
		if w.got != g.got || !bytes.Equal(w.dst, g.dst) || len(w.rest) != len(g.rest) {
			t.Fatalf("step %d (%v): dst %v/%v %d bytes vs %v/%d bytes, rest %d vs %d", i, stream[i].kind, w.got,
				len(w.dst), w.n, g.got, len(g.dst), len(w.rest), len(g.rest))
		}
		for j := range w.rest {
			if !bytes.Equal(w.rest[j], g.rest[j]) {
				t.Fatalf("step %d: message %d differs", i, j)
			}
		}
		if len(w.rest) > 0 || (stream[i].kind == Repair && w.got) {
			recovered++
		}
	}
	if recovered == 0 {
		t.Fatal("the replay recovered nothing: the test does not cover recovery")
	}
}
