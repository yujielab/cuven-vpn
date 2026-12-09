package pmtufit

import (
	"testing"
	"time"
)

func long(n int) []byte {
	b := make([]byte, n)
	b[0], b[4] = 0xc3, 1 // Initial, version 1
	return b
}

func short(n int) []byte {
	b := make([]byte, n)
	b[0] = 0x41
	return b
}

func TestFitDropsProbesOverTheRoom(t *testing.T) {
	var f Fit
	if f.Drop(long(1252), 1000) {
		t.Fatal("dropped the handshake")
	}
	if f.Drop(short(1252), 1000) || f.Drop(short(800), 1000) {
		t.Fatal("dropped a size the flow already uses (room shrank)")
	}
	if f.Drop(short(1400), 1413) {
		t.Fatal("dropped a probe within the room")
	}
	if !f.Drop(short(1427), 1413) {
		t.Fatal("passed a probe over the room")
	}
	if f.Drop(short(1400), 1413) || f.Drop(short(1410), 1413) {
		t.Fatal("dropped a size within the room after a drop")
	}
}

func TestFitBudget(t *testing.T) {
	clock := time.Unix(1000, 0)
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	var f Fit
	f.Drop(long(1200), 1300)
	for i := range fitDropBudget {
		if !f.Drop(short(1452), 1300) {
			t.Fatalf("drop %d passed", i)
		}
	}
	// A sender that skipped DPLPMTUD: the budget is spent, so the size passes and is then in use.
	if f.Drop(short(1452), 1300) || f.Drop(short(1452), 1300) {
		t.Fatal("dropped beyond the budget")
	}
	// A new window allows a new search above the size in use.
	clock = clock.Add(fitDropWindow)
	if !f.Drop(short(1472), 1300) {
		t.Fatal("no drop in a new window")
	}
}

func TestFitLeavesOtherFlowsAlone(t *testing.T) {
	var f Fit
	f.Drop(short(100), 1000) // not a QUIC long header first: not QUIC
	if f.Drop(short(1400), 1000) {
		t.Fatal("dropped a payload of a flow that is not QUIC")
	}
	var g Fit
	g.Drop(long(1200), 1000)
	if g.Drop(long(1400), 1000) {
		t.Fatal("dropped a long header packet")
	}
	var h Fit
	h.Drop(long(1200), 0)
	if h.Drop(short(1400), 0) {
		t.Fatal("dropped with no room (a carrier without datagrams)")
	}
}
