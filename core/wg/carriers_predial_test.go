package wg

import (
	"testing"
	"time"
)

// One speculative TCP connection per network per speculativeTCPEvery (DESIGN19 §3 row 5).
func TestSpeculativeTCPLimiter(t *testing.T) {
	var l speculativeLimiter
	now := time.Now()
	if !l.allow("a", now) {
		t.Fatal("first speculative TCP refused")
	}
	if l.allow("a", now.Add(speculativeTCPEvery-time.Second)) {
		t.Fatal("second speculative TCP within the floor allowed")
	}
	if !l.allow("b", now) {
		t.Fatal("another network refused")
	}
	if !l.allow("a", now.Add(speculativeTCPEvery)) {
		t.Fatal("speculative TCP after the floor refused")
	}
}

// A nil pre-dial is inert: the supervisor calls these unconditionally.
func TestNilPredial(t *testing.T) {
	var p *predial
	p.discard()
	if p.ready() {
		t.Fatal("nil pre-dial ready")
	}
	if _, err := p.take(t.Context(), time.Millisecond); err != errNoPredial {
		t.Fatalf("take = %v", err)
	}
}
