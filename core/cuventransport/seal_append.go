package cuventransport

// fastSealSize is the envelope size SealLimit would choose, for a codec SealLimitAppend and SealLimitHeadroom seal
// in place (versions 3 and 4, not upgraded, a valid frame); ok is false for every other case, which goes through
// SealLimit.
func (c *Codec) fastSealSize(direction Direction, kind Kind, payload []byte, maxWire int) (size int, ok bool) {
	if c.upgrade != nil || direction > ServerToClient || !validPayload(direction, kind, len(payload)) {
		return 0, false
	}
	var overhead int
	switch c.version {
	case Version4:
		overhead = v4Overhead
	case Version3:
		overhead = v3Overhead
	default:
		return 0, false
	}
	minWire := len(payload) + overhead
	maxWire = min(max(maxWire, minWire), MaxDatagramSize)
	return clampWire(c.sizePolicy().TargetSize(direction, policyKind(kind), minWire, maxWire), minWire, maxWire), true
}

func (c *Codec) sealSizeInto(direction Direction, kind Kind, payload, out []byte) error {
	if c.version == Version4 {
		return c.sealV4SizeInto(direction, kind, payload, out)
	}
	return c.sealV3SizeInto(direction, kind, payload, out)
}

// SealLimitAppend is SealLimit that appends the envelope to dst and returns the extended slice; the envelope is
// result[len(dst):]. When dst has the room nothing is allocated: version 3 and 4 envelopes are sealed in place
// there (COST-1, DESIGN19 §2.2). The bytes are SealLimit's; other versions and an upgraded codec are sealed by
// SealLimit and copied.
func (c *Codec) SealLimitAppend(dst []byte, direction Direction, kind Kind, payload []byte, maxWire int) ([]byte, error) {
	size, ok := c.fastSealSize(direction, kind, payload, maxWire)
	if !ok {
		envelope, err := c.SealLimit(direction, kind, payload, maxWire)
		if err != nil {
			return dst, err
		}
		return append(dst, envelope...), nil
	}
	start := len(dst)
	if cap(dst)-start < size {
		grown := make([]byte, start, start+size+v4NonceSize) // the tail holds a version 4 nonce
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:start+size]
	if err := c.sealSizeInto(direction, kind, payload, dst[start:]); err != nil {
		return dst[:start], err
	}
	return dst, nil
}

// SealLimitHeadroom is SealLimit into a new buffer that keeps headroom bytes free in front of the envelope
// (buf[headroom:] is the envelope), in one allocation. A carrier writes its framing there (the CONNECT-UDP
// quarter stream ID and context ID, or a DATAGRAM capsule header), so the envelope is never copied on its way to
// the socket.
func (c *Codec) SealLimitHeadroom(headroom int, direction Direction, kind Kind, payload []byte, maxWire int) ([]byte, error) {
	size, ok := c.fastSealSize(direction, kind, payload, maxWire)
	if !ok {
		envelope, err := c.SealLimit(direction, kind, payload, maxWire)
		if err != nil {
			return nil, err
		}
		buf := make([]byte, headroom+len(envelope))
		copy(buf[headroom:], envelope)
		return buf, nil
	}
	buf := make([]byte, headroom+size, headroom+size+v4NonceSize) // the tail holds a version 4 nonce
	if err := c.sealSizeInto(direction, kind, payload, buf[headroom:]); err != nil {
		return nil, err
	}
	return buf[: headroom+size : headroom+size], nil
}
