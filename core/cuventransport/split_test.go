package cuventransport

import (
	"bytes"
	"testing"
)

func TestSplit(t *testing.T) {
	// Rooms of a 1400 B path, a 1280 B path and the full datagram.
	for _, room := range []int{1400 - 28 - 8 - 25 - 1, 1232 - 25 - 1, MaxDatagramSize} {
		maxPiece := SplitPiece(room)
		for _, n := range []int{maxPiece + 1, maxPiece + 2, 1359, 2 * maxPiece} {
			if n <= maxPiece {
				continue
			}
			message := make([]byte, n)
			for i := range message {
				message[i] = byte(i)
			}
			first, second, ok := SplitPieces(message, maxPiece)
			if !ok || len(first) != maxPiece || len(second) != n-maxPiece {
				t.Fatalf("room %d n=%d: pieces %d and %d", room, n, len(first), len(second))
			}
			var joined []byte
			for index, piece := range [][]byte{first, second} {
				payload := AppendSplit(nil, 0xfffe, uint8(index), piece)
				if len(payload)+v3Overhead > room {
					t.Fatalf("room %d n=%d: piece %d seals to %d B", room, n, index, len(payload)+v3Overhead)
				}
				id, gotIndex, got, err := ParseSplit(payload)
				if err != nil || id != 0xfffe || gotIndex != uint8(index) {
					t.Fatalf("room %d n=%d piece %d: %d %d %v", room, n, index, id, gotIndex, err)
				}
				joined = append(joined, got...)
			}
			if !bytes.Equal(joined, message) {
				t.Fatalf("room %d n=%d: reassembly differs", room, n)
			}
		}
		// A message that fits one piece is sent as Data; one that needs three pieces is refused.
		for _, n := range []int{0, 1, maxPiece, 2*maxPiece + 1} {
			if _, _, ok := SplitPieces(make([]byte, n), maxPiece); ok {
				t.Fatalf("room %d: a message of %d B was split", room, n)
			}
		}
	}
	if SplitPiece(MaxDatagramSize) != MaxPayloadSize-SplitHeader || SplitPiece(v3Overhead+SplitHeader) > 0 {
		t.Fatalf("SplitPiece: %d, %d", SplitPiece(MaxDatagramSize), SplitPiece(v3Overhead+SplitHeader))
	}
	for _, maxPiece := range []int{0, -1, SplitMaxMessage/SplitCount + 1} {
		if _, _, ok := SplitPieces(make([]byte, 100), maxPiece); ok {
			t.Fatalf("maxPiece %d accepted", maxPiece)
		}
	}
	tooLong := AppendSplit(nil, 1, 0, make([]byte, SplitMaxMessage/SplitCount+1))
	for _, bad := range [][]byte{nil, {0, 1, 0, 2}, {0, 1, 2, 2, 'x'}, {0, 1, 0, 3, 'x'}, {0, 1, 0, 1, 'x'},
		{0, 1, 1, 0, 'x'}, tooLong} {
		if _, _, _, err := ParseSplit(bad); err == nil {
			t.Fatalf("accepted %x", bad[:min(len(bad), 8)])
		}
	}
}

func FuzzSplit(f *testing.F) {
	f.Add(AppendSplit(nil, 7, 1, []byte("abc")), 2)
	f.Add([]byte{0, 0, 0, 2, 0}, 1)
	f.Fuzz(func(t *testing.T, payload []byte, maxPiece int) {
		if first, second, ok := SplitPieces(payload, maxPiece); ok {
			if len(first) != maxPiece || len(second) < 1 || len(second) > maxPiece ||
				!bytes.Equal(append(append([]byte(nil), first...), second...), payload) {
				t.Fatalf("SplitPieces(%d B, %d): %d and %d", len(payload), maxPiece, len(first), len(second))
			}
		}
		id, index, piece, err := ParseSplit(payload)
		if err != nil {
			return
		}
		if len(piece) == 0 || index >= SplitCount || !bytes.Equal(AppendSplit(nil, id, index, piece), payload) {
			t.Fatalf("re-encoding changed the payload: %x", payload)
		}
	})
}
