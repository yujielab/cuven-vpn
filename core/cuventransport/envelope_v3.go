package cuventransport

import (
	"crypto/rand"
	"encoding/binary"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	v3NonceSize    = chacha20poly1305.NonceSizeX
	v3MetadataSize = 1 + 4 + 2 // Kind, timestamp, payload length.
	v3Overhead     = v3NonceSize + v3MetadataSize + chacha20poly1305.Overhead
	maxSkewSeconds = int64(MaxClockSkew / time.Second)
)

func (c *Codec) sealV3(direction Direction, kind Kind, payload []byte, maxWire int) ([]byte, error) {
	minWire := len(payload) + v3Overhead
	maxWire = min(max(maxWire, minWire), MaxDatagramSize)
	size := clampWire(c.sizePolicy().TargetSize(direction, policyKind(kind), minWire, maxWire), minWire, maxWire)
	return c.sealV3Size(direction, kind, payload, size)
}

// sizePolicy returns the configured policy or the bucket policy.
func (c *Codec) sizePolicy() SizePolicy {
	if c.policy == nil {
		return bucketPolicy{}
	}
	return c.policy
}

// V3ZeroPadding leaves version 3 padding as zeros instead of filling it from crypto/rand. The padding is inside the
// AEAD, so its ciphertext is indistinguishable either way, and the receiver never reads it (only the stated payload
// length); a cover envelope, which is all padding, then costs one AEAD pass instead of a random fill and a pass.
// false is the previous behaviour, kept as the control arm.
var V3ZeroPadding = true

// sealV3Size seals payload into an envelope of exactly size bytes, which
// must lie in [len(payload)+v3Overhead, MaxDatagramSize].
func (c *Codec) sealV3Size(direction Direction, kind Kind, payload []byte, size int) ([]byte, error) {
	packet := make([]byte, size)
	if err := c.sealV3SizeInto(direction, kind, payload, packet); err != nil {
		return nil, err
	}
	return packet, nil
}

// sealV3SizeInto is sealV3Size into packet (len(packet) is the size), sealed in place.
func (c *Codec) sealV3SizeInto(direction Direction, kind Kind, payload []byte, packet []byte) error {
	size := len(packet)
	nonce := packet[:v3NonceSize]
	cleartext := packet[v3NonceSize : size-chacha20poly1305.Overhead]
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	cleartext[0] = byte(kind)
	binary.BigEndian.PutUint32(cleartext[1:5], uint32(c.clock().Unix()))
	binary.BigEndian.PutUint16(cleartext[5:v3MetadataSize], uint16(len(payload)))
	copy(cleartext[v3MetadataSize:], payload)
	if !V3ZeroPadding {
		if _, err := rand.Read(cleartext[v3MetadataSize+len(payload):]); err != nil {
			return err
		}
	} else {
		clear(cleartext[v3MetadataSize+len(payload):]) // packet may be a reused buffer (SealLimitAppend)
	}
	c.keys[direction].Seal(cleartext[:0], nonce, cleartext, nil)
	return nil
}

func (c *Codec) openV3(direction Direction, dst []byte, packet []byte) (Kind, []byte, error) {
	if len(packet) <= v3Overhead || len(packet) > MaxDatagramSize {
		return 0, nil, errFrame
	}
	if cleartextSize := len(packet) - v3NonceSize - chacha20poly1305.Overhead; cap(dst)-len(dst) < cleartextSize {
		// Decrypt padding into scratch space so the payload still lands in dst.
		var scratch [MaxDatagramSize]byte
		kind, payload, err := c.openV3(direction, scratch[:0], packet)
		if err != nil {
			return 0, nil, err
		}
		dst = append(dst, payload...)
		clear(scratch[:cleartextSize])
		return kind, dst, nil
	}
	output, err := c.keys[direction].Open(dst, packet[:v3NonceSize], packet[v3NonceSize:], nil)
	if err != nil {
		return 0, nil, errFrame
	}
	cleartext := output[len(dst):]
	kind := Kind(cleartext[0])
	timestamp := binary.BigEndian.Uint32(cleartext[1:5])
	size := int(binary.BigEndian.Uint16(cleartext[5:v3MetadataSize]))
	if size > len(cleartext)-v3MetadataSize || !validPayload(direction, kind, size) || !c.fresh(timestamp) {
		clear(cleartext)
		return 0, nil, errFrame
	}
	copy(cleartext, cleartext[v3MetadataSize:v3MetadataSize+size])
	return kind, output[:len(dst)+size], nil
}

// fresh reports whether a version 3 timestamp is within MaxClockSkew of the
// local clock. The 32-bit difference is interpreted as signed, so the check
// keeps working when the seconds counter wraps in 2106.
func (c *Codec) fresh(timestamp uint32) bool {
	delta := int64(int32(uint32(c.clock().Unix()) - timestamp))
	return delta >= -maxSkewSeconds && delta <= maxSkewSeconds
}
