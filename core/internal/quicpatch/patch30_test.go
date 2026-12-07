package quicpatch

import (
	"slices"
	"testing"

	"github.com/quic-go/quic-go"
)

// TestInitialPacketNumberLength (patch 30): a client asked for a 1-byte first packet number sends its first Initial
// with one, as Chromium 158 does, and its later Initial packets with quic-go's 2; the planned first flight still fits
// (the second packet has a byte less room than the plan was asked with) and the handshake completes. 0 keeps 2.
func TestInitialPacketNumberLength(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	rooms := map[int]int{}
	for _, tc := range []struct {
		length int
		want   []int // the client's first two Initial packets' packet number lengths
	}{
		{0, []int{2, 2}},
		{1, []int{1, 2}},
	} {
		plan := func(n, r int) [][]quic.InitialItem { rooms[tc.length] = r; return chromiumLikePlan(n, r) }
		conn, rec := dial(t, server, &quic.Config{
			EnableDatagrams: true, InitialPacketSize: 1250, InitialPacketNumber: 1, InitialDestinationConnectionIDLength: 8,
			InitialPacketNumberLength: tc.length, InitialPlan: plan,
		})
		exchange(t, conn, 4<<10, 1, 100)
		raw := rec.raw()
		dcid := firstDCID(raw[0])
		var lens []int
		var numbers []uint64
		for _, d := range raw {
			if d[0]&0xf0 != 0xc0 {
				continue // not a v1 Initial
			}
			p, err := openClientInitialWith(d, dcid)
			if err != nil {
				t.Fatal(err)
			}
			lens = append(lens, p.pnLen)
			numbers = append(numbers, p.number)
		}
		if len(lens) < 2 || !slices.Equal(lens[:2], tc.want) || slices.Contains(lens[2:], 1) {
			t.Fatalf("length %d: Initial packet number lengths %v (numbers %v), want %v, then 2s", tc.length, lens, numbers, tc.want)
		}
		if numbers[0] != 1 || numbers[1] != 2 {
			t.Fatalf("length %d: Initial packet numbers %v, want 1, 2, …", tc.length, numbers)
		}
		// Both planned packets went out as planned: a plan that did not fit would have been replaced by the
		// ClientHello in order.
		for i := range 2 {
			p, err := openClientInitialWith(raw[i], dcid)
			if err != nil {
				t.Fatal(err)
			}
			fs, err := initialFrames(p.payload)
			if err != nil {
				t.Fatal(err)
			}
			if s := summary(fs); s == "C0 " || s == "_ C0 " {
				t.Fatalf("length %d: Initial %d fell back to in-order data", tc.length, i)
			}
		}
		t.Logf("length %d: Initial packet number lengths %v, plan room %d", tc.length, lens, rooms[tc.length])
	}
	// The plan is asked with the first packet's room: a byte more with a 1-byte packet number.
	if rooms[1] != rooms[0]+1 {
		t.Fatalf("plan rooms %v: the 1-byte first packet number does not leave one more byte", rooms)
	}
}
