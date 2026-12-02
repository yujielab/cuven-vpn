// Package quicinitial opens the Initial packets a QUIC client sends and reassembles the CRYPTO data that carries its
// ClientHello (RFC 9000 §17.2.2, RFC 9001 §5, RFC 9369). It is the one QUIC Initial opener of the core (ROADMAP16
// decision 25): the shield's QUIC gate (DESIGN13 C3) and the fingerprint lab (DESIGN14 X0) share it.
//
// Initial keys are public: anyone who reads the RFC derives them from the client's Destination Connection ID. The
// package uses them only to read what any observer of the path can read, never for a secret (the probe MAC of DESIGN13
// C6 uses crypto/hmac). Its HMAC is a fixed-buffer one, unexported, for that reason.
//
// The package imports only the standard library and never opens a socket or a file (core/shield's TestShieldImports).
// Names pass through its buffers: Assembly.Reset and the opener zero what held them (DESIGN13 I8).
package quicinitial

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// The QUIC versions whose Initial packets the package opens.
const (
	Version1 uint32 = 0x00000001 // RFC 9000
	Version2 uint32 = 0x6b3343cf // RFC 9369
)

var (
	saltV1 = [20]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = [20]byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// Supported reports whether the package opens Initial packets of version.
func Supported(version uint32) bool { return version == Version1 || version == Version2 }

// Keys are one side's Initial packet protection keys (AEAD_AES_128_GCM).
type Keys struct {
	Key [16]byte
	IV  [12]byte
	HP  [16]byte
}

// MaxConnIDLen is the longest connection ID of QUIC versions 1 and 2.
const MaxConnIDLen = 20

// deriver computes Initial keys with fixed buffers: no allocation once built.
type deriver struct {
	inner, outer hash.Hash
	pad          [64]byte
	sum          [32]byte
	prk          [32]byte
	secret       [32]byte
	info         [32]byte
}

func newDeriver() *deriver { return &deriver{inner: sha256.New(), outer: sha256.New()} }

// mac computes HMAC-SHA256(key, a‖b) into d.sum. key is at most 64 bytes.
func (d *deriver) mac(key, a, b []byte) {
	for i := range d.pad {
		d.pad[i] = 0x36
	}
	for i, k := range key {
		d.pad[i] ^= k
	}
	d.inner.Reset()
	d.inner.Write(d.pad[:])
	d.inner.Write(a)
	d.inner.Write(b)
	d.inner.Sum(d.sum[:0])
	for i := range d.pad {
		d.pad[i] ^= 0x36 ^ 0x5c
	}
	d.outer.Reset()
	d.outer.Write(d.pad[:])
	d.outer.Write(d.sum[:])
	d.outer.Sum(d.sum[:0])
}

var counter = [1]byte{1}

// expandLabel is HKDF-Expand-Label(secret, label, "", length) of TLS 1.3 for length ≤ 32 (one HMAC block); the
// output is d.sum[:length].
func (d *deriver) expandLabel(secret []byte, label string, length int) []byte {
	binary.BigEndian.PutUint16(d.info[:2], uint16(length))
	n := copy(d.info[3:], "tls13 ")
	n += copy(d.info[3+n:], label)
	d.info[2] = byte(n)
	d.info[3+n] = 0 // empty context
	d.mac(secret, d.info[:4+n], counter[:])
	return d.sum[:length]
}

// derive computes the Initial keys of one side for the client's Destination Connection ID.
func (d *deriver) derive(version uint32, dcid []byte, server bool, k *Keys) {
	salt, keyLabel, ivLabel, hpLabel := saltV1[:], "quic key", "quic iv", "quic hp"
	if version == Version2 {
		salt, keyLabel, ivLabel, hpLabel = saltV2[:], "quicv2 key", "quicv2 iv", "quicv2 hp"
	}
	d.mac(salt, dcid, nil) // HKDF-Extract(salt, dcid)
	d.prk = d.sum
	side := "client in"
	if server {
		side = "server in"
	}
	copy(d.secret[:], d.expandLabel(d.prk[:], side, 32))
	copy(k.Key[:], d.expandLabel(d.secret[:], keyLabel, 16))
	copy(k.IV[:], d.expandLabel(d.secret[:], ivLabel, 12))
	copy(k.HP[:], d.expandLabel(d.secret[:], hpLabel, 16))
	clear(d.prk[:])
	clear(d.secret[:])
	clear(d.sum[:])
}

// InitialKeys returns the Initial keys of the client (server false) or the server for the client's first Destination
// Connection ID (or the one a Retry chose). ok is false for an unsupported version or an over-long ID.
func InitialKeys(version uint32, dcid []byte, server bool) (k Keys, ok bool) {
	if !Supported(version) || len(dcid) > MaxConnIDLen {
		return k, false
	}
	newDeriver().derive(version, dcid, server, &k)
	return k, true
}
