package wg

import (
	"bytes"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestSplitPieces(t *testing.T) {
	for _, n := range []int{1, 2, 3, 1312, 1405, 2 * cuventransport.MaxPayloadSize} {
		p := bytes.Repeat([]byte{7}, n)
		a, b := splitPieces(p)
		if len(a)+len(b) != n || len(a) < len(b) || len(a)-len(b) > 1 {
			t.Fatalf("%d: %d + %d", n, len(a), len(b))
		}
	}
}

func TestSplitExpiry(t *testing.T) {
	for _, tc := range []struct{ srtt, want time.Duration }{
		{0, splitMinExpiry}, {50 * time.Millisecond, splitMinExpiry}, {300 * time.Millisecond, 600 * time.Millisecond},
		{5 * time.Second, splitMaxExpiry},
	} {
		if got := splitExpiry(tc.srtt); got != tc.want {
			t.Errorf("splitExpiry(%v) = %v, want %v", tc.srtt, got, tc.want)
		}
	}
}

func TestSplitReassembler(t *testing.T) {
	now := time.Unix(1000, 0)
	payload := bytes.Repeat([]byte("abcdefg"), 190) // 1330 B
	a, b := splitPieces(payload)

	t.Run("either order", func(t *testing.T) {
		for _, order := range [][2]int{{0, 1}, {1, 0}} {
			r := newSplitReassembler()
			pieces := [2][]byte{a, b}
			if _, ok := r.add(1, order[0], 2, pieces[order[0]], now, 0, nil); ok {
				t.Fatal("one piece completed a pair")
			}
			got, ok := r.add(1, order[1], 2, pieces[order[1]], now, 0, nil)
			if !ok || !bytes.Equal(got, payload) {
				t.Fatalf("order %v: %v %d bytes", order, ok, len(got))
			}
			if len(r.pending) != 0 || r.incompleteCount() != 0 {
				t.Fatal("state left after delivery")
			}
		}
	})
	t.Run("duplicates and malformed pieces", func(t *testing.T) {
		r := newSplitReassembler()
		r.add(2, 0, 2, a, now, 0, nil)
		if _, ok := r.add(2, 0, 2, a, now, 0, nil); ok {
			t.Fatal("a duplicate piece completed a pair")
		}
		for _, bad := range []struct {
			index, count int
			piece        []byte
		}{{0, 3, a}, {2, 2, a}, {-1, 2, a}, {1, 2, nil}, {1, 2, make([]byte, cuventransport.MaxPayloadSize+1)}} {
			if _, ok := r.add(3, bad.index, bad.count, bad.piece, now, 0, nil); ok {
				t.Fatalf("malformed piece %+v accepted", bad)
			}
		}
		if got, ok := r.add(2, 1, 2, b, now, 0, nil); !ok || !bytes.Equal(got, payload) {
			t.Fatal("the pair after a duplicate")
		}
	})
	t.Run("a lost half expires and is counted", func(t *testing.T) {
		r := newSplitReassembler()
		r.add(4, 0, 2, a, now, 100*time.Millisecond, nil)
		later := now.Add(splitExpiry(100*time.Millisecond) + time.Millisecond)
		if _, ok := r.add(4, 1, 2, b, later, 0, nil); ok {
			t.Fatal("a half joined its pair after the expiry")
		}
		if r.incompleteCount() != 1 {
			t.Fatalf("incomplete %d, want 1", r.incompleteCount())
		}
	})
	t.Run("bounded: the oldest is evicted", func(t *testing.T) {
		r := newSplitReassembler()
		for id := range uint16(maxSplitPending + 5) {
			r.add(id, 0, 2, a, now.Add(time.Duration(id)*time.Microsecond), time.Second, nil)
		}
		if len(r.pending) != maxSplitPending || r.incompleteCount() != 5 {
			t.Fatalf("pending %d, incomplete %d", len(r.pending), r.incompleteCount())
		}
		if _, ok := r.pending[0]; ok {
			t.Fatal("the oldest was kept")
		}
		if got, ok := r.add(maxSplitPending+4, 1, 2, b, now, 0, nil); !ok || !bytes.Equal(got, payload) {
			t.Fatal("the newest pair after eviction")
		}
	})
	// R1: the id wrapped within the expiry; a stale piece 0 and a fresh piece 1 of another length under the same
	// id are not one message: the fresh piece replaces the stale entry and joins its own piece 0.
	t.Run("a wrapped id replaces, never joins", func(t *testing.T) {
		r := newSplitReassembler()
		stale0, _ := splitPieces(bytes.Repeat([]byte{1}, 1300))
		r.add(9, 0, 2, stale0, now, time.Second, nil)
		fresh := bytes.Repeat([]byte{2}, 600)
		f0, f1 := splitPieces(fresh)
		if _, ok := r.add(9, 1, 2, f1, now, time.Second, nil); ok {
			t.Fatal("a fresh piece joined a stale half of another length")
		}
		if r.incompleteCount() != 1 {
			t.Fatalf("incomplete %d, want 1 (the stale half)", r.incompleteCount())
		}
		if got, ok := r.add(9, 0, 2, f0, now, time.Second, nil); !ok || !bytes.Equal(got, fresh) {
			t.Fatal("the fresh message after the replacement")
		}
	})
	t.Run("a pair at the cap is accepted", func(t *testing.T) {
		r := newSplitReassembler()
		big := make([]byte, cuventransport.MaxPayloadSize)
		r.add(5, 0, 2, big, now, 0, nil)
		if _, ok := r.add(5, 1, 2, append(big, 1)[:cuventransport.MaxPayloadSize], now, 0, nil); !ok {
			t.Fatal("a pair at the cap refused")
		}
		if maxSplitTotal != 2*cuventransport.MaxPayloadSize {
			t.Fatal("cap changed")
		}
	})
}
