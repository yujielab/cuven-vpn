package cuventransport

import (
	"bytes"
	"testing"
)

func TestSplit(t *testing.T) {
	for _, n := range []int{2, 3, 1359, 1400, SplitMaxMessage} {
		message := make([]byte, n)
		for i := range message {
			message[i] = byte(i)
		}
		first, second, ok := SplitPieces(message)
		if !ok || len(first) != (n+1)/2 || len(first)-len(second) > 1 {
			t.Fatalf("n=%d: pieces %d and %d", n, len(first), len(second))
		}
		var joined []byte
		for index, piece := range [][]byte{first, second} {
			payload := AppendSplit(nil, 0xfffe, uint8(index), piece)
			if len(payload) > MaxPayloadSize {
				t.Fatalf("n=%d: piece %d payload %d B exceeds an envelope", n, index, len(payload))
			}
			id, gotIndex, got, err := ParseSplit(payload)
			if err != nil || id != 0xfffe || gotIndex != uint8(index) {
				t.Fatalf("n=%d piece %d: %d %d %v", n, index, id, gotIndex, err)
			}
			joined = append(joined, got...)
		}
		if !bytes.Equal(joined, message) {
			t.Fatalf("n=%d: reassembly differs", n)
		}
	}
	for _, n := range []int{0, 1, SplitMaxMessage + 1} {
		if _, _, ok := SplitPieces(make([]byte, n)); ok {
			t.Fatalf("a message of %d B was split", n)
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
	f.Add(AppendSplit(nil, 7, 1, []byte("abc")))
	f.Add([]byte{0, 0, 0, 2, 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		id, index, piece, err := ParseSplit(payload)
		if err != nil {
			return
		}
		if len(piece) == 0 || index >= SplitCount || !bytes.Equal(AppendSplit(nil, id, index, piece), payload) {
			t.Fatalf("re-encoding changed the payload: %x", payload)
		}
	})
}
