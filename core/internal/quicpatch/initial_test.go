package quicpatch

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/quic-go/quic-go/quicvarint"
)

// RFC 9001 §5.2 version 1 initial salt.
var initialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

func hkdfLabel(secret []byte, label string, length int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	full := "tls13 " + label
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}

// initialPacket is a client Initial, decrypted.
type initialPacket struct {
	dcid    []byte
	number  uint64
	pnLen   int // bytes of the packet number on the wire
	payload []byte
}

// openClientInitial decrypts the first (client) Initial packet of a datagram
// with keys from its own DCID: right for a connection's first datagram.
func openClientInitial(d []byte) (*initialPacket, error) { return openClientInitialWith(d, nil) }

// openClientInitialWith decrypts with keys from keyDCID (nil: the packet's
// own DCID). A client keeps its Initial keys from its first DCID even after
// the server's Initial changes the DCID it sends to.
func openClientInitialWith(d, keyDCID []byte) (*initialPacket, error) {
	if len(d) < 7 || d[0]&0xf0 != 0xc0 {
		return nil, errors.New("not an Initial")
	}
	b := d[5:]
	dcid := b[1 : 1+int(b[0])]
	b = b[1+int(b[0]):]
	b = b[1+int(b[0]):] // SCID
	tokenLen, n, err := quicvarint.Parse(b)
	if err != nil {
		return nil, err
	}
	b = b[n+int(tokenLen):]
	length, n, err := quicvarint.Parse(b)
	if err != nil {
		return nil, err
	}
	pnOffset := len(d) - len(b) + n
	if keyDCID == nil {
		keyDCID = dcid
	}
	initial, err := hkdf.Extract(sha256.New, keyDCID, initialSalt)
	if err != nil {
		return nil, err
	}
	secret := hkdfLabel(initial, "client in", 32)
	key, iv, hp := hkdfLabel(secret, "quic key", 16), hkdfLabel(secret, "quic iv", 12), hkdfLabel(secret, "quic hp", 16)
	block, _ := aes.NewCipher(hp)
	packet := append([]byte(nil), d[:pnOffset+int(length)]...)
	var mask [16]byte
	block.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	pnLen := int(packet[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(packet[pnOffset+i])
	}
	aeadBlock, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(aeadBlock)
	nonce := append([]byte(nil), iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	header := packet[:pnOffset+pnLen]
	plain, err := aead.Open(nil, nonce, packet[pnOffset+pnLen:], header)
	if err != nil {
		return nil, err
	}
	return &initialPacket{dcid: dcid, number: pn, pnLen: pnLen, payload: plain}, nil
}

// frame is one frame of an Initial payload: CRYPTO (offset, length), PING or PADDING.
type frame struct {
	kind           byte // 0x06 CRYPTO, 0x01 PING, 0x00 PADDING, 0x02 ACK
	offset, length uint64
}

// initialFrames parses the frames of an Initial payload (PADDING runs merged).
func initialFrames(b []byte) ([]frame, error) {
	var out []frame
	for len(b) > 0 {
		switch b[0] {
		case 0x00:
			if len(out) == 0 || out[len(out)-1].kind != 0 {
				out = append(out, frame{kind: 0})
			}
			out[len(out)-1].length++
			b = b[1:]
		case 0x01:
			out = append(out, frame{kind: 1})
			b = b[1:]
		case 0x06:
			off, n, err := quicvarint.Parse(b[1:])
			if err != nil {
				return nil, err
			}
			l, m, err := quicvarint.Parse(b[1+n:])
			if err != nil {
				return nil, err
			}
			out = append(out, frame{kind: 6, offset: off, length: l})
			b = b[1+n+m+int(l):]
		case 0x02, 0x03:
			// An ACK of the server's Initial (a later packet of a flight
			// that was not sent in one burst): skipped.
			v := b[1:]
			var n, count uint64
			var err error
			fields := 4
			for i := 0; i < fields; i++ {
				var x uint64
				var m int
				if x, m, err = quicvarint.Parse(v); err != nil {
					return nil, err
				}
				if i == 2 {
					count = x
					fields += 2 * int(count)
				}
				v = v[m:]
				n++
			}
			if b[0] == 0x03 {
				for range 3 {
					_, m, err := quicvarint.Parse(v)
					if err != nil {
						return nil, err
					}
					v = v[m:]
				}
			}
			b = v
			out = append(out, frame{kind: 2})
		default:
			return out, nil // others end the walk; clients' first Initials have none
		}
	}
	return out, nil
}
