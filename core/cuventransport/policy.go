package cuventransport

// SizePolicy chooses the total wire length of a version 3 envelope. The codec
// fills the difference between the encrypted metadata plus payload and the
// chosen length with random padding inside the ciphertext.
//
// Implementations must be safe for concurrent use. A result outside
// [minWire, maxWire] is clamped by the codec, so a faulty policy can waste
// bandwidth but cannot produce an oversized or truncated datagram.
type SizePolicy interface {
	TargetSize(direction Direction, kind Kind, minWire, maxWire int) int
}
