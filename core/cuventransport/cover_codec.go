package cuventransport

// Cover is a cover-traffic envelope. It exists only in version 3, in both
// directions, and its receiver drops it after authentication.
const Cover Kind = 4

// MaxCoverBody is the longest cover body a sender produces. Receivers accept
// any length from 1 to MaxPayloadSize and read only the first bytes.
const MaxCoverBody = 64

// SealCover seals body (1 to MaxCoverBody bytes) as a Cover envelope whose
// total length the size policy chooses as if it carried a Data payload of
// dataLen bytes; the rest is random padding inside the ciphertext. The
// envelope is never longer than maxWire and never shorter than len(body)+47.
//
// Step 0 stub: unit 3 implements it; the signature is fixed.
func (c *Codec) SealCover(direction Direction, body []byte, dataLen, maxWire int) ([]byte, error) {
	_, _, _, _ = direction, body, dataLen, maxWire
	return nil, errFrame
}
