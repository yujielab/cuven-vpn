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
func (c *Codec) SealCover(direction Direction, body []byte, dataLen, maxWire int) ([]byte, error) {
	if n := c.upgraded(); n != nil { // REL-1b
		return n.SealCover(direction, body, dataLen, maxWire)
	}
	if direction > ServerToClient {
		return nil, errDirection
	}
	minWire := len(body) + c.Overhead()
	maxWire = min(maxWire, MaxDatagramSize)
	if c.version < Version3 || len(body) < 1 || len(body) > MaxCoverBody || maxWire < minWire {
		return nil, errFrame
	}
	// The policy sizes the envelope as Data of max(dataLen, len(body))
	// bytes, so cover follows the size distribution of real packets.
	asData := min(max(dataLen, len(body))+c.Overhead(), maxWire)
	size := clampWire(c.sizePolicy().TargetSize(direction, Data, asData, maxWire), minWire, maxWire)
	if c.version == Version4 {
		return c.sealV4Size(direction, Cover, body, size)
	}
	return c.sealV3Size(direction, Cover, body, size)
}
