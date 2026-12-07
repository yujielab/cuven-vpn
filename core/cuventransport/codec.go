// Package cuventransport implements the Cuven UDP envelope for WireGuard packets.
//
// Version 3 is the default. Its wire form is a 24-byte random nonce followed
// by XChaCha20-Poly1305 ciphertext and tag, with no additional data. The
// encrypted plaintext is a one-byte kind, a four-byte big-endian Unix
// timestamp in seconds, a two-byte big-endian payload length, the payload and
// random padding up to the length chosen by a SizePolicy. Receivers reject
// envelopes whose timestamp differs from their clock by more than
// MaxClockSkew.
//
// Version 1 and 2 remain for raw UDP relays started with an explicit legacy
// flag. Version 1 starts with the four bytes 43 56 57 01, a one-byte kind, and
// a 24-byte random nonce; the header is authenticated as additional data.
// Version 2 transmits only a random nonce followed by the ciphertext and tag.
// Its encrypted data starts with a one-byte kind and a two-byte big-endian
// payload length, then the payload and up to 128 random padding bytes.
//
// HKDF-SHA256 derives an independent key per version and direction using an
// empty salt and a versioned info label.
package cuventransport

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeySize         = chacha20poly1305.KeySize
	TokenSize       = 16
	MaxDatagramSize = 1452
	// MaxPayloadSize is the largest payload every envelope version carries.
	// It is set by version 3, which has the largest fixed overhead.
	MaxPayloadSize = MaxDatagramSize - v3Overhead
	Overhead       = headerSize + chacha20poly1305.Overhead // Version 1 overhead.

	// MaxClockSkew is the largest difference between a version 3 timestamp
	// and the receiver's clock that is still accepted.
	MaxClockSkew = 90 * time.Second

	magic      = "CVW\x01"
	kindOffset = len(magic)
	nonceStart = kindOffset + 1
	headerSize = nonceStart + chacha20poly1305.NonceSizeX
)

type Version uint8

const (
	Version1 Version = 1
	Version2 Version = 2
	Version3 Version = 3
)

type Direction uint8

const (
	ClientToServer Direction = iota
	ServerToClient
)

type Kind uint8

const (
	Data Kind = iota + 1
	Probe
	ProbeAck
)

// Envelope kinds after Cover (core/REGISTRY.md; Cover, kind 4, is in cover_codec.go). PQInit (client to relay,
// one of two fragments of PQInitFragmentSize bytes) and PQAck (relay to client, exactly PQAckSize bytes) carry DESIGN15 I12a's hybrid
// exchange on raw UDP (pq_raw.go), version 3 only, split so that each fits one envelope. DataReport is still
// reserved, and validPayload refuses it: a Data envelope whose padding holds one TLV, in both directions, sent only
// after the prs bit (NegPrs) is negotiated. SeqData and Repair are DESIGN19 LOSSY-1's (NegFEC, HTTPS/3 only, version
// 3 only): SeqData is a Data envelope with a 32-bit sequence number and TLVs ahead of the packet (seqdata.go), and
// Repair carries one repair symbol of core/internal/fec with its header. Split is reserved for DESIGN19 throughput option C (NegSpl,
// HTTPS/3 only), refused until it lands: one of two pieces of a WireGuard message too large for the DATAGRAM room
// (split.go).
const (
	PQInit     Kind = 5
	PQAck      Kind = 6
	DataReport Kind = 7
	SeqData    Kind = 8
	Repair     Kind = 9
	Split      Kind = 10
)

var (
	errKeySize   = errors.New("Cuven envelope key must contain 32 bytes")
	errDirection = errors.New("invalid Cuven envelope direction")
	errFrame     = errors.New("invalid Cuven envelope")
	errVersion   = errors.New("unsupported Cuven envelope version")
)

// Codec encrypts and authenticates envelopes of one configured wire version.
// It is safe for concurrent use.
type Codec struct {
	keys    [2]cipher.AEAD
	version Version
	policy  SizePolicy       // Version 3 only; nil selects DefaultSizePolicy.
	now     func() time.Time // Tests replace the clock; nil means time.Now.
	// pqRoot is the static half of the I12a hybrid schedule (pq_raw.go), set
	// when pqReady: version 3 codecs of a relay key.
	pqRoot  [KeySize]byte
	pqReady bool
	// pqSession marks the codec of a session key from that exchange.
	pqSession bool
	// upgrade is set on an early HTTPS/3 codec (REL-1b, NewHTTPS3EarlyCodec): once the TLS handshake completes it
	// seals with the exporter-bound codec (connect_udp.go, Upgrade). Shared by the codec's copies.
	upgrade *codecUpgrade
	// v4 is the version 4 state per direction (envelope_v4.go): pointers, so every copy of the codec shares one
	// counter and one window.
	v4 [2]*v4State
	// flight is a version 4 codec's bounded allowance for the client's request flight under the v3 exporter-bound
	// key (ENVELOPE-V4 §4.4); nil elsewhere.
	flight *v4Flight
}

// NewCodec returns a version 3 codec.
func NewCodec(key []byte) (*Codec, error) {
	return NewCodecVersion(key, Version3)
}

func NewCodecVersion(key []byte, version Version) (*Codec, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	var domain string
	switch version {
	case Version1:
		domain = "cuven/wireguard-envelope/v1/"
	case Version2:
		domain = "cuven/wireguard-envelope/v2/"
	case Version3:
		domain = "cuven/wireguard-envelope/v3/"
	default:
		return nil, errVersion
	}
	c := &Codec{version: version}
	if version == Version3 {
		root, err := pqRoot(key)
		if err != nil {
			return nil, err
		}
		c.pqRoot, c.pqReady = root, true
	}
	for direction, label := range []string{"client-to-server", "server-to-client"} {
		derived, err := hkdf.Key(sha256.New, key, nil, domain+label, KeySize)
		if err != nil {
			return nil, err
		}
		c.keys[direction], err = chacha20poly1305.NewX(derived)
		clear(derived)
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

// WithSizePolicy returns a copy of c that pads version 3 envelopes with p.
// A nil policy selects DefaultSizePolicy. Version 1 and 2 codecs ignore it.
func (c *Codec) WithSizePolicy(p SizePolicy) *Codec {
	copied := *c
	copied.policy = p
	return &copied
}

func validateKey(key []byte) error {
	if len(key) != KeySize {
		return errKeySize
	}
	var zero [KeySize]byte
	if bytes.Equal(key, zero[:]) {
		return errors.New("Cuven envelope key must be nonzero")
	}
	return nil
}

// Seal encrypts payload into one envelope of at most MaxDatagramSize bytes.
func (c *Codec) Seal(direction Direction, kind Kind, payload []byte) ([]byte, error) {
	return c.SealLimit(direction, kind, payload, MaxDatagramSize)
}

// SealLimit is Seal with a lower bound on the envelope length, for example the
// largest QUIC datagram the path carries. Padding never makes the envelope
// longer than maxWire. If the unpadded envelope is already longer than
// maxWire it is returned without padding, so the caller can still send it by
// other means. Version 1 envelopes have no padding and ignore maxWire.
func (c *Codec) SealLimit(direction Direction, kind Kind, payload []byte, maxWire int) ([]byte, error) {
	if n := c.upgraded(); n != nil { // REL-1b
		return n.SealLimit(direction, kind, payload, maxWire)
	}
	if direction > ServerToClient {
		return nil, errDirection
	}
	if !validPayload(direction, kind, len(payload)) || (v3Only(kind) && c.version < Version3) {
		return nil, errFrame
	}
	switch c.version {
	case Version4:
		return c.sealV4(direction, kind, payload, maxWire)
	case Version3:
		return c.sealV3(direction, kind, payload, maxWire)
	case Version2:
		padding, err := randomPadding(len(payload), maxWire)
		if err != nil {
			return nil, err
		}
		return c.sealV2(direction, kind, payload, padding)
	}
	packet := make([]byte, headerSize, len(payload)+Overhead)
	copy(packet, magic)
	packet[kindOffset] = byte(kind)
	nonce := packet[nonceStart:headerSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return c.keys[direction].Seal(packet, nonce, payload, packet), nil
}

func (c *Codec) Open(direction Direction, packet []byte) (Kind, []byte, error) {
	return c.OpenTo(direction, nil, packet)
}

// OpenTo appends authenticated plaintext to dst. The dst and packet buffers
// must not overlap. The result reuses dst whenever its spare capacity holds the
// payload; padding is decrypted in place only when dst also has room for it.
// Version 3 envelopes are also rejected when their timestamp is more than
// MaxClockSkew away from the local clock. Every failure returns the same error.
func (c *Codec) OpenTo(direction Direction, dst []byte, packet []byte) (Kind, []byte, error) {
	if c.upgrade != nil { // REL-1b
		return c.upgrade.open(c, direction, dst, packet)
	}
	if direction > ServerToClient {
		return 0, nil, errDirection
	}
	switch c.version {
	case Version4:
		return c.openV4(direction, dst, packet)
	case Version3:
		return c.openV3(direction, dst, packet)
	case Version2:
		kind, payload, err := c.openV2(direction, dst, packet)
		if err == nil && v3Only(kind) {
			// Cover and the post-quantum exchange exist only in version 3.
			clear(payload[len(dst):])
			return 0, nil, errFrame
		}
		return kind, payload, err
	}
	if len(packet) <= Overhead || len(packet) > MaxDatagramSize || string(packet[:kindOffset]) != magic {
		return 0, nil, errFrame
	}
	kind := Kind(packet[kindOffset])
	if v3Only(kind) || !validPayload(direction, kind, len(packet)-Overhead) {
		return 0, nil, errFrame
	}
	payload, err := c.keys[direction].Open(dst, packet[nonceStart:headerSize], packet[headerSize:], packet[:headerSize])
	if err != nil {
		return 0, nil, errFrame
	}
	return kind, payload, nil
}

// nonce returns the random nonce of an envelope the codec has opened.
func (c *Codec) nonce(packet []byte) []byte {
	if c.version == Version1 {
		return packet[nonceStart:headerSize]
	}
	return packet[:chacha20poly1305.NonceSizeX]
}

func (c *Codec) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func validPayload(direction Direction, kind Kind, size int) bool {
	switch kind {
	case Data:
		return size > 0 && size <= MaxPayloadSize
	case Probe:
		return direction == ClientToServer && size == TokenSize
	case ProbeAck:
		return direction == ServerToClient && size == TokenSize
	case Cover:
		// Both directions. Codecs of versions 1 and 2 reject it separately.
		return size > 0 && size <= MaxPayloadSize
	case PQInit:
		// Version 3 only, like Cover.
		return direction == ClientToServer && size == PQInitFragmentSize
	case PQAck:
		return direction == ServerToClient && size == PQAckSize
	case SeqData:
		// Both directions, version 3 only; the header, TLVs, and the message (which may be empty: TLVs only).
		return size >= SeqDataHeader && size <= MaxPayloadSize
	case Repair:
		// Both directions, version 3 only; a repair header and a symbol of at least its 2-byte length.
		return size >= RepairMinSize && size <= MaxPayloadSize
	case Split:
		// Both directions, version 3 only; a Split payload's header and one non-empty piece (split.go).
		return size > SplitHeader && size <= SplitHeader+SplitMaxMessage/SplitCount
	default:
		return kind != 0 && kind == testValidKind && size > 0 && size <= MaxPayloadSize
	}
}

// testValidKind, set only by tests, is one more kind validPayload accepts in
// both directions: a stand-in for the next kind a lane enables.
var testValidKind Kind

// v3Only reports whether kind exists only in version 3 envelopes.
func v3Only(kind Kind) bool {
	return kind == Cover || kind == PQInit || kind == PQAck || kind == Split || kind == SeqData || kind == Repair
}

// RepairMinSize is the smallest Repair payload: core/internal/fec's 11-byte header and a 2-byte symbol length.
const RepairMinSize = 13

// REL-1b (hs): the upgrade of an early HTTPS/3 codec to the exporter-bound one (connect_udp.go, Upgrade).

// earlyKeyGrace is how long after the upgrade an envelope under the early key is still opened (until the peer's
// first envelope under the session key, at most this long): enough for a 0-RTT probe retransmitted in 1-RTT after
// PTO backoff on a lossy 300 ms path (about 1 + 2 + 4 s).
const earlyKeyGrace = 10 * time.Second

// upgraded returns the session codec to seal with, carrying this copy's size policy, or nil before the upgrade.
func (c *Codec) upgraded() *Codec {
	if c.upgrade == nil {
		return nil
	}
	n := c.upgrade.load()
	if n == nil {
		return nil
	}
	withPolicy := *n // always a copy: comparing policies could panic on a non-comparable policy type
	withPolicy.policy = c.policy
	return &withPolicy
}

// codecUpgrade is the shared upgrade state of an early codec and its copies.
type codecUpgrade struct {
	next atomic.Pointer[Codec]
	at   atomic.Int64 // when next was set (time.Since(upgradeEpoch), monotonic), for earlyKeyGrace
	// peer[d]: an envelope in direction d opened under next, so the early key is refused in d from now on.
	peer [2]atomic.Bool
	// lazy, when set before the codec is shared, returns the session codec once it can be made (the relay: once its
	// handshake has completed), so an envelope under the session key that arrives before the upgrading goroutine
	// has run is not dropped.
	lazy   func() *Codec
	lazyMu sync.Mutex
}

var upgradeEpoch = time.Now()

// set installs next once.
func (u *codecUpgrade) set(next *Codec) {
	if u.next.CompareAndSwap(nil, next) {
		u.at.Store(int64(time.Since(upgradeEpoch)))
	}
}

// load returns next, trying lazy first when it is not set yet.
func (u *codecUpgrade) load() *Codec {
	if n := u.next.Load(); n != nil || u.lazy == nil {
		return n
	}
	u.lazyMu.Lock()
	defer u.lazyMu.Unlock()
	if n := u.next.Load(); n != nil {
		return n
	}
	if n := u.lazy(); n != nil {
		u.set(n)
	}
	return u.next.Load()
}

func (u *codecUpgrade) open(c *Codec, direction Direction, dst, packet []byte) (Kind, []byte, error) {
	if direction > ServerToClient {
		return 0, nil, errDirection
	}
	if n := u.load(); n != nil {
		kind, payload, err := n.OpenTo(direction, dst, packet)
		if err == nil {
			u.peer[direction].Store(true)
			return kind, payload, nil
		}
		at := u.at.Load() // 0: set an instant ago (next is published before at)
		if u.peer[direction].Load() || (at != 0 && time.Since(upgradeEpoch)-time.Duration(at) > earlyKeyGrace) {
			return 0, nil, err
		}
	}
	early := *c
	early.upgrade = nil
	kind, payload, err := early.OpenTo(direction, dst, packet)
	if n := u.load(); n != nil && err == nil {
		n.forgiveFailure(direction) // an early-key envelope in the grace is not a failed open (ENVELOPE-V4 §4.3)
	}
	return kind, payload, err
}
