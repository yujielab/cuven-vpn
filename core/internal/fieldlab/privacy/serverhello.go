//go:build fieldlab

package privacy

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"net/netip"

	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
)

// ServerGroups returns the key-exchange group each ServerHello selected, connection by connection: TLS over TCP is
// read in clear; a QUIC server's Initial is opened with the Initial keys any observer derives from the client's
// first Destination Connection ID. 0 marks a connection whose ServerHello was not found.
func ServerGroups(packets []Packet, server netip.AddrPort) []uint16 {
	var out []uint16
	tcp := map[netip.AddrPort][]byte{}
	tcpDone := map[netip.AddrPort]bool{}
	var tcpOrder []netip.AddrPort
	type quicConn struct {
		keys   quicinitial.Keys
		crypto []byte
		done   bool
	}
	quic := map[netip.AddrPort]*quicConn{}
	var quicOrder []netip.AddrPort
	for _, p := range packets {
		switch {
		case p.UDP && p.Dst == server:
			if _, ok := quic[p.Src]; ok {
				continue
			}
			version, dcid, ok := quicinitial.DCID(p.Payload)
			if !ok {
				continue
			}
			keys, ok := quicinitial.InitialKeys(version, dcid, true)
			if !ok {
				continue
			}
			quic[p.Src] = &quicConn{keys: keys}
			quicOrder = append(quicOrder, p.Src)
		case p.UDP && p.Src == server:
			c := quic[p.Dst]
			if c == nil || c.done {
				continue
			}
			for d := p.Payload; len(d) > 0 && d[0]&0x80 != 0; {
				h, ok := quicinitial.ParseLongHeader(d)
				if !ok || h.End == 0 || h.End > len(d) {
					break
				}
				if h.Type == quicinitial.TypeInitial {
					if plain, ok := openInitial(d[:h.End], h, c.keys); ok {
						c.crypto = cryptoFrames(plain, c.crypto)
					}
				}
				d = d[h.End:]
			}
			if g, ok := serverHelloGroup(c.crypto); ok {
				c.done = true
				out = append(out, g)
			}
		case !p.UDP && p.Src == server && len(p.Payload) > 0:
			if tcpDone[p.Dst] {
				continue
			}
			if _, seen := tcp[p.Dst]; !seen {
				tcpOrder = append(tcpOrder, p.Dst)
			}
			tcp[p.Dst] = append(tcp[p.Dst], p.Payload...)
			var hs []byte
			for r := tcp[p.Dst]; len(r) >= 5 && r[0] == 22; {
				n := int(binary.BigEndian.Uint16(r[3:]))
				if len(r) < 5+n {
					break
				}
				hs = append(hs, r[5:5+n]...)
				r = r[5+n:]
			}
			if g, ok := serverHelloGroup(hs); ok {
				tcpDone[p.Dst] = true
				out = append(out, g)
			} else if len(tcp[p.Dst]) > 0 && tcp[p.Dst][0] != 22 {
				tcpDone[p.Dst] = true
			}
		}
	}
	for _, a := range tcpOrder {
		if !tcpDone[a] {
			out = append(out, 0)
		}
	}
	for _, a := range quicOrder {
		if !quic[a].done {
			out = append(out, 0)
		}
	}
	return out
}

// openInitial removes header protection from one Initial packet and decrypts it (RFC 9001 §5).
func openInitial(pkt []byte, h quicinitial.Header, k quicinitial.Keys) ([]byte, bool) {
	if h.PNOffset+4+16 > len(pkt) {
		return nil, false
	}
	hp, err := aes.NewCipher(k.HP[:])
	if err != nil {
		return nil, false
	}
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[h.PNOffset+4:h.PNOffset+20])
	hdr := append([]byte(nil), pkt[:h.PNOffset+4]...)
	hdr[0] ^= mask[0] & 0x0f
	pnLen := int(hdr[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[h.PNOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(hdr[h.PNOffset+i])
	}
	hdr = hdr[:h.PNOffset+pnLen]
	block, err := aes.NewCipher(k.Key[:])
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	nonce := k.IV
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	plain, err := aead.Open(nil, nonce[:], pkt[h.PNOffset+pnLen:], hdr)
	return plain, err == nil
}

// cryptoFrames appends the CRYPTO data of plain at its offsets into stream (Initial packets carry PADDING, PING,
// ACK and CRYPTO frames only).
func cryptoFrames(plain, stream []byte) []byte {
	r := plain
	varint := func() (uint64, bool) {
		if len(r) == 0 {
			return 0, false
		}
		n := 1 << (r[0] >> 6)
		if len(r) < n {
			return 0, false
		}
		v := uint64(r[0] & 0x3f)
		for i := 1; i < n; i++ {
			v = v<<8 | uint64(r[i])
		}
		r = r[n:]
		return v, true
	}
	for len(r) > 0 {
		t, ok := varint()
		if !ok {
			return stream
		}
		switch t {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			var fields [4]uint64
			for i := range fields {
				if fields[i], ok = varint(); !ok {
					return stream
				}
			}
			for i := uint64(0); i < fields[2]; i++ {
				varint()
				varint()
			}
			if t == 0x03 {
				varint()
				varint()
				varint()
			}
		case 0x06: // CRYPTO
			off, ok1 := varint()
			n, ok2 := varint()
			if !ok1 || !ok2 || n > uint64(len(r)) || off > 1<<16 {
				return stream
			}
			if end := int(off) + int(n); end > len(stream) {
				stream = append(stream, make([]byte, end-len(stream))...)
			}
			copy(stream[off:], r[:n])
			r = r[n:]
		default:
			return stream
		}
	}
	return stream
}

// serverHelloGroup reads the key_share group a ServerHello (the first handshake message of hs) selected.
func serverHelloGroup(hs []byte) (uint16, bool) {
	if len(hs) < 4 || hs[0] != 2 {
		return 0, false
	}
	size := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+size {
		return 0, false
	}
	b := hs[4 : 4+size]
	if len(b) < 35 {
		return 0, false
	}
	b = b[34:] // version, random
	sid := int(b[0])
	if len(b) < 1+sid+3+2 {
		return 0, false
	}
	b = b[1+sid+3:] // session id, cipher suite, compression
	ext := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+ext {
		return 0, false
	}
	for e := b[2 : 2+ext]; len(e) >= 4; {
		typ, n := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
		if 4+n > len(e) {
			break
		}
		if typ == 51 && n >= 2 {
			return binary.BigEndian.Uint16(e[4:]), true
		}
		e = e[4+n:]
	}
	return 0, true // a ServerHello without key_share (TLS 1.2)
}
