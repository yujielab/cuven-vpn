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
		s.add(id)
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

	// Sparse IDs, 1, 5, 9, ...: each starts a range, up to the bound.
	var sparse romeIDs
	for i := range romeMaxIDRanges {
		sparse.add(uint64(4*i + 1))
	}
	if len(sparse.r) != romeMaxIDRanges {
		t.Fatalf("%d ranges, want %d", len(sparse.r), romeMaxIDRanges)
	}
	// Fix-check 2, item 2: at the bound the lowest gap closes (2–4 count as used) and the new ID gets its own range,
	// so the IDs just below the highest one, perhaps still in flight, stay free.
	top := uint64(4*romeMaxIDRanges + 100)
	sparse.add(top)
	if len(sparse.r) != romeMaxIDRanges || !sparse.has(3) || sparse.r[0] != [2]uint64{1, 5} || !sparse.has(top) {
		t.Fatalf("at the bound: %d ranges, first %v, has(3) %v", len(sparse.r), sparse.r[0], sparse.has(3))
	}
	if sparse.has(top-1) || sparse.has(4*romeMaxIDRanges-2) {
		t.Fatal("IDs just below the highest one were taken")
	}
	// An ID in the gap closed next is recorded without a range of its own.
	sparse.add(7)
	if !sparse.has(7) || sparse.r[0] != [2]uint64{1, 9} || len(sparse.r) != romeMaxIDRanges-1 {
		t.Fatalf("an ID in the lowest gap: first %v, %d ranges", sparse.r[0], len(sparse.r))
	}
}

// The session refuses a reused flow ID with 400 and never refuses an ID for the range bound; a late upward ID just
// below the highest stays free (fix-check 2, item 2).
func TestRomeFlowIDBound(t *testing.T) {
	s := &romeSession{user: &romeUser{flows: 1 << 30}}
	for i := range romeMaxIDRanges + 100 { // every other ID lost with a dying connection: a gap each
		if e := s.acquireFlow(uint64(2*i + 3)); e != "" {
			t.Fatalf("flow %d: %s", i, e)
		}
	}
	if e := s.acquireFlow(3); e != rome.ErrRequest {
		t.Fatalf("reused ID: %q, want %q", e, rome.ErrRequest)
	}
	high := uint64(2*(romeMaxIDRanges+100) + 1)
	if e := s.acquireFlow(high - 1); e != "" {
		t.Fatalf("a late ID just below the highest: %q", e)
	}
	if e := s.acquireFlow(4); e != rome.ErrRequest { // between 3 and 5: a gap closed at the bound
		t.Fatalf("an ID in a closed low gap: %q, want %q", e, rome.ErrRequest)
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
