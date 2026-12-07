package cuventransport

import (
	"encoding/binary"
	"errors"
)

// DESIGN19 throughput option C (NEG spl, HTTPS/3 only, version 3 only; reserved until the carrier side lands): the
// Split envelope's payload. When a sealed Data envelope would not fit the HTTPS/3 DATAGRAM room (paths under about
// 1446 B, and during PMTUD), the sender carries its WireGuard message in two Split envelopes, each sealed, padded and
// replay-checked like any envelope, so that an outer loss stays a plain loss instead of riding the reliable stream:
//
//	id u16 (big endian) | index u8 | count u8 | piece (at least 1 byte)
//
// id increments per direction and session and wraps; count is SplitCount; index is 0 or 1. Piece 0 holds the first
// ceil(n/2) bytes of the message. The receiver delivers piece 0 ‖ piece 1 as one Data payload and drops an
// incomplete pair (no retransmission). Cover, PQInit/PQAck, DataReport, SeqData and Repair are never split.

const (
	// SplitHeader is the fixed part of a Split payload.
	SplitHeader = 4
	// SplitCount is the only piece count of version 1.
	SplitCount = 2
	// SplitMaxMessage bounds a reassembled message: two pieces of a full envelope payload.
	SplitMaxMessage = SplitCount * (MaxPayloadSize - SplitHeader)
)

var errSplit = errors.New("invalid Cuven Split payload")

// SplitPieces returns the two pieces of message: the first ceil(n/2) bytes, then the rest. Both alias message. A
// message of fewer than two bytes, or longer than SplitMaxMessage, cannot be split.
func SplitPieces(message []byte) (first, second []byte, ok bool) {
	if len(message) < SplitCount || len(message) > SplitMaxMessage {
		return nil, nil, false
	}
	half := (len(message) + 1) / 2
	return message[:half], message[half:], true
}

// AppendSplit appends a Split payload carrying piece index of the message numbered id.
func AppendSplit(dst []byte, id uint16, index uint8, piece []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, id)
	dst = append(dst, index, SplitCount)
	return append(dst, piece...)
}

// ParseSplit splits a Split payload. piece aliases payload. It refuses a count other than SplitCount, an index out
// of range, an empty piece or a piece longer than half of SplitMaxMessage.
func ParseSplit(payload []byte) (id uint16, index uint8, piece []byte, err error) {
	if len(payload) <= SplitHeader || len(payload) > SplitHeader+SplitMaxMessage/SplitCount {
		return 0, 0, nil, errSplit
	}
	id, index, count := binary.BigEndian.Uint16(payload), payload[2], payload[3]
	if count != SplitCount || index >= count {
		return 0, 0, nil, errSplit
	}
	return id, index, payload[SplitHeader:], nil
}
