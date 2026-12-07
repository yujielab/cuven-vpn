package pqpsk

import (
	"bytes"
	"testing"
)

func TestPadding(t *testing.T) {
	if RotateSize > PaddedSize || CTSize > PaddedSize {
		t.Fatalf("size class %d below a request (%d) or an answer (%d)", PaddedSize, RotateSize, CTSize)
	}
	rotate := bytes.Repeat([]byte{7}, RotateSize)
	rotate[0] = OpRotate
	revert := bytes.Repeat([]byte{7}, RevertSize)
	revert[0] = OpRevert
	for _, body := range [][]byte{rotate, revert} {
		padded := PadRequest(body)
		if len(padded) != PaddedSize {
			t.Fatal(len(padded))
		}
		got, isPadded, err := UnpadRequest(padded)
		if err != nil || !isPadded || !bytes.Equal(got, body) {
			t.Fatalf("op %d: %v %v", body[0], isPadded, err)
		}
		bad := bytes.Clone(padded)
		bad[PaddedSize-1] = 1
		if _, _, err := UnpadRequest(bad); err == nil {
			t.Fatal("non-zero padding accepted")
		}
	}
	if got, padded, err := UnpadRequest(rotate); err != nil || padded || !bytes.Equal(got, rotate) {
		t.Fatal("unpadded request changed")
	}
	ct := bytes.Repeat([]byte{3}, CTSize)
	if got, err := UnpadAnswer(OpRotate, PadAnswer(ct)); err != nil || !bytes.Equal(got, ct) {
		t.Fatal(err)
	}
	if got, err := UnpadAnswer(OpRevert, PadAnswer(nil)); err != nil || got != nil {
		t.Fatal(err)
	}
	if _, err := UnpadAnswer(OpRevert, PadAnswer(ct)); err == nil {
		t.Fatal("a revert answer with content accepted")
	}
	if _, err := UnpadAnswer(OpRotate, ct); err == nil {
		t.Fatal("an unpadded answer accepted")
	}
}

func FuzzUnpad(f *testing.F) {
	f.Add(PadRequest([]byte{OpRotate}))
	f.Fuzz(func(t *testing.T, body []byte) {
		if req, padded, err := UnpadRequest(body); err == nil && padded {
			if _, err := ParseRequest(req); err != nil {
				t.Fatalf("unpadded %d bytes do not parse", len(req))
			}
		}
		_, _ = UnpadAnswer(OpRotate, body)
		_, _ = UnpadAnswer(OpRevert, body)
	})
}
