package cuventransport

import (
	"bytes"
	"testing"
)

func TestSeqData(t *testing.T) {
	message := bytes.Repeat([]byte{7}, 100)
	for _, nack := range []*SeqNack{nil, {First: 0xfffffff0, Mask: 0x80000001}} {
		payload := AppendSeqData(nil, 0xdeadbeef, nack, message)
		seq, gotNack, gotMessage, err := ParseSeqData(payload)
		if err != nil || seq != 0xdeadbeef || !bytes.Equal(gotMessage, message) {
			t.Fatalf("round trip: %x %v %v", seq, err, len(gotMessage))
		}
		if (nack == nil) != (gotNack == nil) || nack != nil && *nack != *gotNack {
			t.Fatalf("nack %+v, want %+v", gotNack, nack)
		}
	}
	// A NACK alone, and an unknown TLV skipped.
	payload := AppendSeqData(nil, 1, &SeqNack{First: 5, Mask: 3}, nil)
	if _, nack, msg, err := ParseSeqData(payload); err != nil || nack == nil || len(msg) != 0 {
		t.Fatalf("nack alone: %v %v %d", nack, err, len(msg))
	}
	unknown := []byte{0, 0, 0, 2, 4, 9, 2, 0xaa, 0xbb, 'x'}
	if seq, nack, msg, err := ParseSeqData(unknown); err != nil || seq != 2 || nack != nil || string(msg) != "x" {
		t.Fatalf("unknown TLV: %d %v %q %v", seq, nack, msg, err)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 1}, {0, 0, 0, 1, 3, 1}, {0, 0, 0, 1, 2, 1, 5},
		{0, 0, 0, 1, 4, 1, 2, 0, 0}} {
		if _, _, _, err := ParseSeqData(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func FuzzSeqData(f *testing.F) {
	f.Add(AppendSeqData(nil, 9, &SeqNack{First: 1, Mask: 2}, []byte("abc")))
	f.Add([]byte{0, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		seq, nack, message, err := ParseSeqData(payload)
		if err != nil {
			return
		}
		again, nack2, message2, err := ParseSeqData(AppendSeqData(nil, seq, nack, message))
		if err != nil || again != seq || !bytes.Equal(message, message2) || (nack == nil) != (nack2 == nil) {
			t.Fatalf("re-encoding changed the payload: %x", payload)
		}
	})
}
