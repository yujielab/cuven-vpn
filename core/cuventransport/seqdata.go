package cuventransport

import (
	"encoding/binary"
	"errors"
)

// DESIGN19 LOSSY-1 (NEG fec, HTTPS/3 only): the SeqData envelope's payload. It numbers the inner WireGuard message
// per direction, so the receiver can feed it to the loss-repair decoder (core/internal/fec) and ask again for what
// repair could not recover:
//
//	seq u32 (big endian) | tlvLen u8 | tlvLen bytes of TLVs | the WireGuard message
//
// One TLV is defined: SeqTLVNack (type 1, length 8): firstSeq u32 and a u32 mask of the sequence numbers from it that
// the sender of the TLV still misses after repair (bit i is firstSeq+i), for the bounded retransmission. A SeqData
// envelope may carry no message (only a TLV). Unknown TLV types are skipped.

const (
	// SeqDataHeader is the fixed part of a SeqData payload: the sequence number and the TLV length.
	SeqDataHeader = 5
	// SeqTLVNack is the NACK TLV's type.
	SeqTLVNack  = 1
	seqNackSize = 2 + 8
)

var errSeqData = errors.New("invalid Cuven SeqData payload")

// SeqNack is one NACK: the sequence numbers First+i for every bit i set in Mask.
type SeqNack struct {
	First uint32
	Mask  uint32
}

// AppendSeqData appends a SeqData payload: seq, an optional NACK, then message.
func AppendSeqData(dst []byte, seq uint32, nack *SeqNack, message []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, seq)
	if nack == nil {
		dst = append(dst, 0)
	} else {
		dst = append(dst, seqNackSize, SeqTLVNack, 8)
		dst = binary.BigEndian.AppendUint32(dst, nack.First)
		dst = binary.BigEndian.AppendUint32(dst, nack.Mask)
	}
	return append(dst, message...)
}

// ParseSeqData splits a SeqData payload. message aliases payload; nack is nil without a NACK TLV.
func ParseSeqData(payload []byte) (seq uint32, nack *SeqNack, message []byte, err error) {
	if len(payload) < SeqDataHeader {
		return 0, nil, nil, errSeqData
	}
	seq = binary.BigEndian.Uint32(payload[:4])
	tlvLen := int(payload[4])
	if len(payload) < SeqDataHeader+tlvLen {
		return 0, nil, nil, errSeqData
	}
	tlvs := payload[SeqDataHeader : SeqDataHeader+tlvLen]
	for len(tlvs) > 0 {
		if len(tlvs) < 2 || len(tlvs) < 2+int(tlvs[1]) {
			return 0, nil, nil, errSeqData
		}
		kind, value := tlvs[0], tlvs[2:2+int(tlvs[1])]
		if kind == SeqTLVNack {
			if len(value) != 8 || nack != nil {
				return 0, nil, nil, errSeqData
			}
			nack = &SeqNack{First: binary.BigEndian.Uint32(value[:4]), Mask: binary.BigEndian.Uint32(value[4:])}
		}
		tlvs = tlvs[2+int(tlvs[1]):]
	}
	return seq, nack, payload[SeqDataHeader+tlvLen:], nil
}
