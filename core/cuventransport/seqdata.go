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
// TLVs (each type at most once; unknown types are skipped):
//
//   - SeqTLVNack (type 1, length 8): firstSeq u32 and a u32 mask of the sequence numbers from it that the sender of
//     the TLV still misses after repair (bit i is firstSeq+i), for the bounded retransmission;
//   - SeqTLVLoss (type 2, length 9): the loss the sender of the TLV measures on what it receives, as its running
//     totals: lost u32 | judged u32 (wrapping; internal/fec's LossJudge) | flags u8 (bit 0: the sender is in Low Data
//     Mode; other bits are sent 0 and ignored), every 50 ms, so the other side sets its repair level
//     (internal/fec's Controller).
//
// A SeqData envelope may carry no message (only TLVs).

const (
	// SeqDataHeader is the fixed part of a SeqData payload: the sequence number and the TLV length.
	SeqDataHeader = 5
	// SeqTLVNack and SeqTLVLoss are the TLV types.
	SeqTLVNack  = 1
	SeqTLVLoss  = 2
	seqNackSize = 2 + 8
	seqLossSize = 2 + 9
	// SeqLossConstrained is the loss report's Low Data Mode flag.
	SeqLossConstrained = 1
)

var errSeqData = errors.New("invalid Cuven SeqData payload")

// SeqNack is one NACK: the sequence numbers First+i for every bit i set in Mask.
type SeqNack struct {
	First uint32
	Mask  uint32
}

// SeqLoss is one loss report: the reporter's running totals and whether it is in Low Data Mode.
type SeqLoss struct {
	Lost, Judged uint32
	Constrained  bool
}

// SeqTLVs are the TLVs of one SeqData payload; nil fields are absent.
type SeqTLVs struct {
	Nack *SeqNack
	Loss *SeqLoss
}

// AppendSeqData appends a SeqData payload: seq, the TLVs, then message.
func AppendSeqData(dst []byte, seq uint32, tlvs SeqTLVs, message []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, seq)
	n := 0
	if tlvs.Nack != nil {
		n += seqNackSize
	}
	if tlvs.Loss != nil {
		n += seqLossSize
	}
	dst = append(dst, byte(n))
	if tlvs.Nack != nil {
		dst = append(dst, SeqTLVNack, 8)
		dst = binary.BigEndian.AppendUint32(dst, tlvs.Nack.First)
		dst = binary.BigEndian.AppendUint32(dst, tlvs.Nack.Mask)
	}
	if tlvs.Loss != nil {
		dst = append(dst, SeqTLVLoss, 9)
		dst = binary.BigEndian.AppendUint32(dst, tlvs.Loss.Lost)
		dst = binary.BigEndian.AppendUint32(dst, tlvs.Loss.Judged)
		flags := byte(0)
		if tlvs.Loss.Constrained {
			flags = SeqLossConstrained
		}
		dst = append(dst, flags)
	}
	return append(dst, message...)
}

// ParseSeqData splits a SeqData payload. message aliases payload.
func ParseSeqData(payload []byte) (seq uint32, tlvs SeqTLVs, message []byte, err error) {
	if len(payload) < SeqDataHeader {
		return 0, SeqTLVs{}, nil, errSeqData
	}
	seq = binary.BigEndian.Uint32(payload[:4])
	tlvLen := int(payload[4])
	if len(payload) < SeqDataHeader+tlvLen {
		return 0, SeqTLVs{}, nil, errSeqData
	}
	area := payload[SeqDataHeader : SeqDataHeader+tlvLen]
	for len(area) > 0 {
		if len(area) < 2 || len(area) < 2+int(area[1]) {
			return 0, SeqTLVs{}, nil, errSeqData
		}
		kind, value := area[0], area[2:2+int(area[1])]
		switch kind {
		case SeqTLVNack:
			if len(value) != 8 || tlvs.Nack != nil {
				return 0, SeqTLVs{}, nil, errSeqData
			}
			tlvs.Nack = &SeqNack{First: binary.BigEndian.Uint32(value[:4]), Mask: binary.BigEndian.Uint32(value[4:])}
		case SeqTLVLoss:
			if len(value) != 9 || tlvs.Loss != nil {
				return 0, SeqTLVs{}, nil, errSeqData
			}
			tlvs.Loss = &SeqLoss{Lost: binary.BigEndian.Uint32(value), Judged: binary.BigEndian.Uint32(value[4:]),
				Constrained: value[8]&SeqLossConstrained != 0} // other flag bits ignored
		}
		area = area[2+int(area[1]):]
	}
	return seq, tlvs, payload[SeqDataHeader+tlvLen:], nil
}
