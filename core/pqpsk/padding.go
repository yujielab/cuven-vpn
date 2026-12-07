package pqpsk

import "crypto/subtle"

// DESIGN19 PRIV-1: a rotation that rides the live carrier connection (NEG bit pqi) pads its request and its answer
// to one size class each, so a rotation, a revert and their answers all look the same on the wire: PaddedSize bytes,
// the request or answer followed by zeros. A relay that sees a PaddedSize body answers with PaddedSize bytes.

// PaddedSize is the size class of a padded request and of its answer. It holds the largest request (RotateSize)
// and the largest answer (CTSize).
const PaddedSize = 1280

// PadRequest returns body followed by zeros up to PaddedSize; body is a request (RotateSize or RevertSize).
func PadRequest(body []byte) []byte {
	out := make([]byte, PaddedSize)
	copy(out, body)
	return out
}

// UnpadRequest returns the request inside a padded body: its length follows from its operation, and every byte
// after it must be zero. A body of RotateSize or RevertSize is returned as it is (an unpadded request).
func UnpadRequest(body []byte) (request []byte, padded bool, err error) {
	if len(body) != PaddedSize {
		return body, false, nil
	}
	var n int
	switch body[0] {
	case OpRotate:
		n = RotateSize
	case OpRevert:
		n = RevertSize
	default:
		return nil, false, errFormat
	}
	if !allZero(body[n:]) {
		return nil, false, errFormat
	}
	return body[:n], true, nil
}

// PadAnswer returns an answer body (the ciphertext of a rotation, nothing for a revert) padded to PaddedSize.
func PadAnswer(ct []byte) []byte {
	out := make([]byte, PaddedSize)
	copy(out, ct)
	return out
}

// UnpadAnswer returns the ciphertext inside a padded rotation answer (op OpRotate), or nil for a revert, and fails
// unless the body is PaddedSize bytes with zeros after its content.
func UnpadAnswer(op byte, body []byte) ([]byte, error) {
	if len(body) != PaddedSize {
		return nil, errFormat
	}
	n := 0
	if op == OpRotate {
		n = CTSize
	}
	if !allZero(body[n:]) {
		return nil, errFormat
	}
	if n == 0 {
		return nil, nil
	}
	return append([]byte(nil), body[:n]...), nil
}

func allZero(b []byte) bool {
	var acc byte
	for _, c := range b {
		acc |= c
	}
	return subtle.ConstantTimeByteEq(acc, 0) == 1
}
