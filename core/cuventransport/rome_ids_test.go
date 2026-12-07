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

	var sparse romeIDs
	for i := range romeMaxIDRanges {
		if !sparse.add(uint64(2*i + 1)) {
			t.Fatalf("sparse ID %d refused before the bound", i)
		}
	}
	if sparse.add(uint64(2*romeMaxIDRanges + 1)) {
		t.Fatal("an ID starting a range past the bound was added")
	}
	if !sparse.add(2) { // joins two ranges: allowed at the bound, and frees one
		t.Fatal("an ID that joins ranges was refused at the bound")
	}
	if len(sparse.r) != romeMaxIDRanges-1 || !sparse.has(1) || !sparse.has(2) || !sparse.has(3) {
		t.Fatalf("joined: %d ranges", len(sparse.r))
	}
}

// The session refuses a flow ID past the range bound with 429 and keeps refusing reused ones with 400.
func TestRomeFlowIDBound(t *testing.T) {
	s := &romeSession{user: &romeUser{flows: 1 << 30}}
	for i := range romeMaxIDRanges {
		if e := s.acquireFlow(uint64(2*i + 1)); e != "" {
			t.Fatalf("flow %d: %s", i, e)
		}
	}
	if e := s.acquireFlow(1); e != rome.ErrRequest {
		t.Fatalf("reused ID: %q, want %q", e, rome.ErrRequest)
	}
	if e := s.acquireFlow(uint64(2*romeMaxIDRanges + 1)); e != rome.ErrLimit {
		t.Fatalf("an ID past the bound: %q, want %q", e, rome.ErrLimit)
	}
}
