package cuventransport

import (
	"math/rand/v2"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// romeIDs is the used-flow-ID set: upward IDs, in any arrival order, collapse to one range, and sparse IDs are
// bounded (review item 5: a stream of refused flow requests grew the set without bound).
func TestRomeIDs(t *testing.T) {
	var s romeIDs
	ids := rand.Perm(10000)
	for _, i := range ids {
		id := uint64(i + 1)
		if s.has(id) {
			t.Fatalf("%d present before it was added", id)
		}
		if !s.add(id) {
			t.Fatalf("add(%d) refused", id)
		}
		if !s.has(id) {
			t.Fatalf("%d missing after add", id)
		}
	}
	if len(s.r) != 1 || s.r[0] != [2]uint64{1, 10000} {
		t.Fatalf("1..10000 in random order: %d ranges, first %v", len(s.r), s.r[0])
	}
	if s.has(0) || s.has(10001) {
		t.Fatal("an ID outside the range is present")
	}

	// Sparse IDs, 1, 5, 9, ...: each starts a range.
	var sparse romeIDs
	for i := range romeMaxIDRanges {
		if !sparse.add(uint64(4*i + 1)) {
			t.Fatalf("sparse ID %d refused before the bound", i)
		}
	}
	if sparse.add(3) {
		t.Fatal("an ID opening a new gap below the highest range was added past the bound")
	}
	// Fix-check IMPORTANT 2: above the highest range an ID extends it, so upward numbering never stops working.
	top := uint64(4*romeMaxIDRanges + 100)
	if !sparse.add(top) || !sparse.has(top) || !sparse.has(top-50) || len(sparse.r) != romeMaxIDRanges {
		t.Fatalf("an ID above the highest range at the bound: has %v, %d ranges", sparse.has(top), len(sparse.r))
	}
	if !sparse.add(2) { // joins a range: allowed at the bound
		t.Fatal("an ID that joins a range was refused at the bound")
	}
	if !sparse.add(3) || !sparse.add(4) || !sparse.has(1) || !sparse.has(3) || !sparse.has(5) || len(sparse.r) != romeMaxIDRanges-1 {
		t.Fatalf("joined: %d ranges", len(sparse.r))
	}
}

// The session refuses a reused flow ID with 400, and past the range bound only an ID that would open a gap below
// its highest range (429); upward IDs keep working after any number of gaps (fix-check IMPORTANT 2).
func TestRomeFlowIDBound(t *testing.T) {
	s := &romeSession{user: &romeUser{flows: 1 << 30}}
	for i := range romeMaxIDRanges + 100 { // every other ID lost with a dying connection: a gap each
		if e := s.acquireFlow(uint64(2*i + 1)); e != "" {
			t.Fatalf("flow %d: %s", i, e)
		}
	}
	if e := s.acquireFlow(1); e != rome.ErrRequest {
		t.Fatalf("reused ID: %q, want %q", e, rome.ErrRequest)
	}
	if e := s.acquireFlow(2); e != "" {
		t.Fatalf("an ID joining a range at the bound: %q", e)
	}
}

// Fix-check IMPORTANT 2's probe: with one flow allowed, a client alternating an accepted flow and a 429 past 4096
// rounds still has its next upward IDs accepted, because a refused ID counts as used and leaves no gap.
func TestRomeFlowIDsAfterRefusals(t *testing.T) {
	s := &romeSession{user: &romeUser{flows: 1}}
	id := uint64(0)
	for round := range romeMaxIDRanges + 500 {
		id++
		if e := s.acquireFlow(id); e != "" {
			t.Fatalf("round %d: the open flow %d: %q", round, id, e)
		}
		id++
		if e := s.acquireFlow(id); e != rome.ErrLimit {
			t.Fatalf("round %d: a second flow %d: %q, want %q", round, id, e, rome.ErrLimit)
		}
		s.releaseFlow()
	}
	for range 100 {
		id++
		if e := s.acquireFlow(id); e != "" {
			t.Fatalf("upward ID %d after the refusals: %q", id, e)
		}
		s.releaseFlow()
	}
	if len(s.ids.r) != 1 {
		t.Fatalf("%d ID ranges after refusals, want 1", len(s.ids.r))
	}
}
