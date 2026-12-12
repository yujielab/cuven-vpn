package rome

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// udpfec fragments: a payload over the room splits into even pieces within the room that join back in any order;
// duplicates are ignored, malformed pieces refused, and the reassembler's memory stays bounded.
func TestFragmentsRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for _, size := range []int{1201, 1453, 2000, 5000} {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		pieces := Fragments(b, 7, 1200)
		if len(pieces) < 2 {
			t.Fatalf("%d B: %d pieces", size, len(pieces))
		}
		for _, p := range pieces {
			if len(p) > 1200 {
				t.Fatalf("%d B: a piece of %d B over the room", size, len(p))
			}
		}
		var r Reassembler
		order := rng.Perm(len(pieces))
		for i, j := range order {
			out, err := r.Add(pieces[j][FragmentHeader-3:])
			if err != nil {
				t.Fatal(err)
			}
			if i < len(order)-1 && out != nil || i == len(order)-1 && !bytes.Equal(out, b) {
				t.Fatalf("%d B: piece %d of %d gave %d B", size, i, len(order), len(out))
			}
			if i == 0 {
				if out, _ := r.Add(pieces[j][FragmentHeader-3:]); out != nil {
					t.Fatal("a duplicate completed a payload")
				}
			}
		}
	}
	if Fragments(make([]byte, 1000), 1, 1200) != nil {
		t.Fatal("split a payload that fits")
	}
	if Fragments(make([]byte, 9*1200), 1, 1200) != nil {
		t.Fatal("split into more than MaxFragments")
	}
}

func TestReassemblerRefusesAndEvicts(t *testing.T) {
	var r Reassembler
	for _, bad := range [][]byte{{0}, {0, 1, 0x01}, {0, 1, 0x09}, {0, 1, 0x22}} {
		if _, err := r.Add(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	// More incomplete payloads than slots: the oldest go, the newest completes.
	for id := range uint16(reasmSlots + 3) {
		if out, _ := r.Add([]byte{byte(id >> 8), byte(id), 0x02, 'a'}); out != nil {
			t.Fatal("one piece of two completed")
		}
	}
	if r.Dropped != 3 {
		t.Fatalf("dropped %d, want 3", r.Dropped)
	}
	last := uint16(reasmSlots + 2)
	out, _ := r.Add([]byte{byte(last >> 8), byte(last), 0x12, 'b'})
	if string(out) != "ab" {
		t.Fatalf("joined %q", out)
	}
	if out, _ := r.Add([]byte{0, 0, 0x12, 'b'}); out != nil {
		t.Fatal("an evicted payload completed")
	}
}

func BenchmarkReassembleUDP(b *testing.B) {
	pieces := Fragments(make([]byte, 1400), 1, 1200)
	var r Reassembler
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Add(pieces[0][1:]); err != nil {
			b.Fatal(err)
		}
		if whole, err := r.Add(pieces[1][1:]); err != nil || len(whole) != 1400 {
			b.Fatalf("got %d bytes, %v", len(whole), err)
		}
	}
}
