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
// id increments per direction and session and wraps; count is SplitCount; index is 0 or 1. Piece 0 holds as much of
// the message as fits the room after sealing, piece 1 the remainder (lead, after hs's measurement: equal halves each
// padded to the room cost 1.42 wire bytes per payload byte). Both pieces are padded by the size policy as usual; a
// piece is never sent unpadded, which would show exact inner sizes. The receiver delivers piece 0 ‖ piece 1 as one Data payload and drops an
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

// SplitPiece returns the largest piece whose sealed Split envelope fits a datagram room of room bytes (the HTTPS/3
// DATAGRAM payload room after the context prefix): room less the version 3 overhead and SplitHeader, at most
// SplitMaxMessage/SplitCount. It is 0 or less when no piece fits.
func SplitPiece(room int) int {
	return min(room-v3Overhead-SplitHeader, SplitMaxMessage/SplitCount)
}

// SplitPieces returns the two pieces of message for pieces of at most maxPiece bytes (SplitPiece of the room): the
// first maxPiece bytes, then the remainder. Both alias message. It refuses (ok false) a maxPiece below 1 or above
// SplitMaxMessage/SplitCount, a message that fits one piece (send it as Data) and one that needs more than two.
func SplitPieces(message []byte, maxPiece int) (first, second []byte, ok bool) {
	if maxPiece < 1 || maxPiece > SplitMaxMessage/SplitCount || len(message) <= maxPiece ||
		len(message) > SplitCount*maxPiece {
		return nil, nil, false
	}
	return message[:maxPiece], message[maxPiece:], true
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
