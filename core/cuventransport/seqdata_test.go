package cuventransport

import (
	"bytes"
	"testing"
)

func seqTLVsEqual(a, b SeqTLVs) bool {
	if (a.Nack == nil) != (b.Nack == nil) || a.Nack != nil && *a.Nack != *b.Nack {
		return false
	}
	return (a.Loss == nil) == (b.Loss == nil) && (a.Loss == nil || *a.Loss == *b.Loss)
}

func TestSeqData(t *testing.T) {
	message := bytes.Repeat([]byte{7}, 100)
	loss := SeqLoss{Lost: 0xfffffff0, Judged: 7, Constrained: true}
	for _, tlvs := range []SeqTLVs{{}, {Nack: &SeqNack{First: 0xfffffff0, Mask: 0x80000001}}, {Loss: &loss},
		{Nack: &SeqNack{First: 5, Mask: 3}, Loss: &loss}} {
		payload := AppendSeqData(nil, 0xdeadbeef, tlvs, message)
		seq, got, gotMessage, err := ParseSeqData(payload)
		if err != nil || seq != 0xdeadbeef || !bytes.Equal(gotMessage, message) || !seqTLVsEqual(got, tlvs) {
			t.Fatalf("round trip of %+v: %x %+v %v %d", tlvs, seq, got, err, len(gotMessage))
		}
	}
	// TLVs alone; an unknown TLV skipped; a loss above 100 % clamped on encoding.
	payload := AppendSeqData(nil, 1, SeqTLVs{Nack: &SeqNack{First: 5, Mask: 3}}, nil)
	if _, tlvs, msg, err := ParseSeqData(payload); err != nil || tlvs.Nack == nil || len(msg) != 0 {
		t.Fatalf("nack alone: %+v %v %d", tlvs, err, len(msg))
	}
	unknown := []byte{0, 0, 0, 2, 4, 9, 2, 0xaa, 0xbb, 'x'}
	if seq, tlvs, msg, err := ParseSeqData(unknown); err != nil || seq != 2 || tlvs.Nack != nil || string(msg) != "x" {
		t.Fatalf("unknown TLV: %d %+v %q %v", seq, tlvs, msg, err)
	}
	// Flag bits other than Low Data Mode are ignored on receipt.
	flags := []byte{0, 0, 0, 1, 11, 2, 9, 0, 0, 0, 3, 0, 0, 0, 9, 0xfe}
	if _, tlvs, _, err := ParseSeqData(flags); err != nil || *tlvs.Loss != (SeqLoss{Lost: 3, Judged: 9}) {
		t.Fatalf("flags: %+v %v", tlvs, err)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 1}, {0, 0, 0, 1, 3, 1}, {0, 0, 0, 1, 2, 1, 5},
		{0, 0, 0, 1, 4, 1, 2, 0, 0}, {0, 0, 0, 1, 3, 2, 1, 0}, {0, 0, 0, 1, 4, 2, 2, 0x27, 0x11},
		{0, 0, 0, 1, 8, 2, 2, 0, 1, 2, 2, 0, 1},
		{0, 0, 0, 1, 10, 2, 8, 0, 0, 0, 1, 0, 0, 0, 2},                                       // a loss TLV of length 8
		{0, 0, 0, 1, 12, 2, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0},                                // and of length 10
		{0, 0, 0, 1, 22, 2, 9, 0, 0, 0, 1, 0, 0, 0, 2, 0, 2, 9, 0, 0, 0, 1, 0, 0, 0, 2, 0}} { // a repeated loss TLV
		if _, _, _, err := ParseSeqData(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func FuzzSeqData(f *testing.F) {
	loss := SeqLoss{Lost: 1, Judged: 9}
	f.Add(AppendSeqData(nil, 9, SeqTLVs{Nack: &SeqNack{First: 1, Mask: 2}, Loss: &loss}, []byte("abc")))
	f.Add([]byte{0, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		seq, tlvs, message, err := ParseSeqData(payload)
		if err != nil {
			return
		}
		again, tlvs2, message2, err := ParseSeqData(AppendSeqData(nil, seq, tlvs, message))
		if err != nil || again != seq || !bytes.Equal(message, message2) || !seqTLVsEqual(tlvs, tlvs2) {
			t.Fatalf("re-encoding changed the payload: %x", payload)
		}
	})
}
