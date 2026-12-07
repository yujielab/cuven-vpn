//go:build advlab

// Package fingerprint is DESIGN14 X0's passive fingerprint suite inside the Adversary Lab (build tag advlab, never
// linked into the Network Extension): it opens the client's first QUIC flight (RFC 9001 §5, v1 and v2), reassembles
// its CRYPTO data into the ClientHello, decodes the transport parameters, turns a first flight into features and
// rates how separable two sets of first flights are (an in-house logistic regression, cross-validated AUC with a
// bootstrap interval).
//
// It stands alone until WP-LAB's trace and classify packages land; Classifier is the seam they will fill.
package fingerprint

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// QUIC versions the opener knows.
const (
	Version1 uint32 = 0x00000001
	Version2 uint32 = 0x6b3343cf
)

var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

var errInitial = errors.New("fingerprint: not a client Initial")

// InitialKeys are one direction's Initial packet protection keys.
type InitialKeys struct {
	Secret, Key, IV, HP []byte
}

// ClientInitialKeys derives the client's Initial keys from the client's first destination connection ID
// (RFC 9001 §5.2; RFC 9369 §3.3 for v2).
func ClientInitialKeys(version uint32, dcid []byte) (InitialKeys, error) {
	salt, prefix := saltV1, "quic "
	switch version {
	case Version1:
	case Version2:
		salt, prefix = saltV2, "quicv2 "
	default:
		return InitialKeys{}, errInitial
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return InitialKeys{}, err
	}
	secret := expandLabel(initial, "client in", 32)
	return InitialKeys{
		Secret: secret,
		Key:    expandLabel(secret, prefix+"key", 16),
		IV:     expandLabel(secret, prefix+"iv", 12),
		HP:     expandLabel(secret, prefix+"hp", 16),
	}, nil
}

func expandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err) // a fixed, valid length
	}
	return out
}

// Packet is one decrypted long-header Initial packet.
type Packet struct {
	Version    uint32
	DCID, SCID []byte
	Token      []byte
	Number     uint64
	NumberLen  int    // bytes the packet number takes on the wire (1–4)
	Size       int    // bytes on the wire, header included
	Payload    []byte // the decrypted frames
}

// OpenDatagram decrypts the client Initial packets coalesced in one UDP datagram. Packets after the last Initial
// (0-RTT, Handshake) and trailing padding are ignored; keys come from the first packet's DCID unless dcid is set
// (later datagrams of the same connection use the first one's, as a retransmission after Retry does not).
func OpenDatagram(d []byte, dcid []byte) ([]Packet, error) {
	if len(d) == 0 {
		return nil, errInitial
	}
	var out []Packet
	for len(d) > 0 {
		p, rest, err := openInitial(d, dcid)
		if err != nil {
			if len(out) > 0 {
				return out, nil // something other than an Initial follows
			}
			return nil, err
		}
		if dcid == nil {
			dcid = p.DCID
		}
		out = append(out, p)
		d = rest
	}
	return out, nil
}

func openInitial(d, keyDCID []byte) (Packet, []byte, error) {
	if len(d) < 7 || d[0]&0xc0 != 0xc0 {
		return Packet{}, nil, errInitial
	}
	p := Packet{Version: binary.BigEndian.Uint32(d[1:5])}
	initialType := byte(0)
	if p.Version == Version2 {
		initialType = 1
	}
	if (d[0]>>4)&3 != initialType {
		return Packet{}, nil, errInitial
	}
	r := d[5:]
	take := func(n int) []byte {
		if n < 0 || n > len(r) {
			r = nil
			return nil
		}
		b := r[:n]
		r = r[n:]
		return b
	}
	var ok bool
	if len(r) < 1 {
		return Packet{}, nil, errInitial
	}
	p.DCID = take(int(r[0]) + 1)
	if p.DCID == nil || len(p.DCID) > 21 || len(r) < 1 {
		return Packet{}, nil, errInitial
	}
	p.DCID = p.DCID[1:]
	p.SCID = take(int(r[0]) + 1)
	if p.SCID == nil || len(p.SCID) > 21 {
		return Packet{}, nil, errInitial
	}
	p.SCID = p.SCID[1:]
	var tokenLen, length uint64
	if tokenLen, r, ok = varint(r); !ok || tokenLen > uint64(len(r)) {
		return Packet{}, nil, errInitial
	}
	p.Token = take(int(tokenLen))
	if length, r, ok = varint(r); !ok || length < 20 || length > uint64(len(r)) {
		return Packet{}, nil, errInitial
	}
	pnOffset := len(d) - len(r)
	end := pnOffset + int(length)
	if keyDCID == nil {
		keyDCID = p.DCID
	}
	keys, err := ClientInitialKeys(p.Version, keyDCID)
	if err != nil {
		return Packet{}, nil, err
	}
	packet := append([]byte(nil), d[:end]...)
	hp, err := aes.NewCipher(keys.HP)
	if err != nil {
		return Packet{}, nil, err
	}
	var mask [16]byte
	hp.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	pnLen := int(packet[0]&3) + 1
	p.NumberLen = pnLen
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
		p.Number = p.Number<<8 | uint64(packet[pnOffset+i])
	}
	block, err := aes.NewCipher(keys.Key)
	if err != nil {
		return Packet{}, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Packet{}, nil, err
	}
	nonce := append([]byte(nil), keys.IV...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(p.Number >> (8 * i))
	}
	p.Payload, err = aead.Open(nil, nonce, packet[pnOffset+pnLen:], packet[:pnOffset+pnLen])
	if err != nil {
		return Packet{}, nil, err
	}
	p.Size = end
	return p, d[end:], nil
}

// varint reads a QUIC variable-length integer (RFC 9000 §16).
func varint(b []byte) (uint64, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, nil, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, b[n:], true
}

// Frame kinds an Initial payload carries.
const (
	FramePadding = 0x00
	FramePing    = 0x01
	FrameACK     = 0x02
	FrameCrypto  = 0x06
	FrameClose   = 0x1c
)

// Frame is one frame of an Initial payload. Consecutive PADDING bytes are one Frame whose Length is the run's.
type Frame struct {
	Kind   byte
	Offset uint64 // CRYPTO
	Length uint64 // CRYPTO data or PADDING run
	Data   []byte // CRYPTO
}

// Frames parses an Initial payload. Only the frames RFC 9000 §17.2.2 allows in Initials are accepted.
func Frames(b []byte) ([]Frame, error) {
	var out []Frame
	for len(b) > 0 {
		var ok bool
		switch b[0] {
		case FramePadding:
			if len(out) == 0 || out[len(out)-1].Kind != FramePadding {
				out = append(out, Frame{Kind: FramePadding})
			}
			out[len(out)-1].Length++
			b = b[1:]
		case FramePing:
			out = append(out, Frame{Kind: FramePing})
			b = b[1:]
		case FrameCrypto:
			f := Frame{Kind: FrameCrypto}
			if f.Offset, b, ok = varint(b[1:]); !ok {
				return nil, errInitial
			}
			if f.Length, b, ok = varint(b); !ok || f.Length > uint64(len(b)) {
				return nil, errInitial
			}
			f.Data, b = b[:f.Length], b[f.Length:]
			out = append(out, f)
		case FrameACK, FrameACK + 1:
			ecn := b[0] == FrameACK+1
			var v uint64
			b = b[1:]
			for range 3 { // largest, delay, range count
				if v, b, ok = varint(b); !ok {
					return nil, errInitial
				}
			}
			ranges := v
			if _, b, ok = varint(b); !ok { // first range
				return nil, errInitial
			}
			for i := uint64(0); i < 2*ranges; i++ {
				if _, b, ok = varint(b); !ok {
					return nil, errInitial
				}
			}
			if ecn {
				for range 3 {
					if _, b, ok = varint(b); !ok {
						return nil, errInitial
					}
				}
			}
			out = append(out, Frame{Kind: FrameACK})
		case FrameClose:
			var n uint64
			b = b[1:]
			for range 2 { // error code, frame type
				if _, b, ok = varint(b); !ok {
					return nil, errInitial
				}
			}
			if n, b, ok = varint(b); !ok || n > uint64(len(b)) {
				return nil, errInitial
			}
			b = b[n:]
			out = append(out, Frame{Kind: FrameClose})
		default:
			return nil, errInitial
		}
	}
	return out, nil
}

// maxCrypto bounds the reassembled CRYPTO stream.
const maxCrypto = 64 << 10

// Reassemble returns the contiguous CRYPTO stream from offset 0 that frames cover, in any order and with overlaps
// (whose bytes must agree).
func Reassemble(frames []Frame) ([]byte, error) {
	var size uint64
	for _, f := range frames {
		if f.Kind == FrameCrypto {
			if f.Offset > maxCrypto || f.Offset+f.Length > maxCrypto {
				return nil, errInitial
			}
			size = max(size, f.Offset+f.Length)
		}
	}
	buf := make([]byte, size)
	have := make([]bool, size)
	for _, f := range frames {
		if f.Kind != FrameCrypto {
			continue
		}
		for i, c := range f.Data {
			at := f.Offset + uint64(i)
			if have[at] && buf[at] != c {
				return nil, errInitial
			}
			buf[at], have[at] = c, true
		}
	}
	n := 0
	for n < len(have) && have[n] {
		n++
	}
	return buf[:n], nil
}
