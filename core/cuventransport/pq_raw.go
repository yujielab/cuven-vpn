package cuventransport

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

// DESIGN15 I12a: the hybrid key schedule of raw UDP envelopes (WP-PQ, 实验性). Raw UDP has no TLS exporter, so
// its envelope key is the static relay key and has no forward secrecy at all. A client that wants it sends one
// PQInit envelope (an X25519 public key and an ML-KEM-768 encapsulation key) under the static key; the relay
// answers with one PQAck envelope (its X25519 public key and the ML-KEM ciphertext), also under the static key.
// Both then derive
//
//	root = HKDF-SHA256(ikm = rk, salt = nil, info = "cuven/v4")                       (at codec construction)
//	k    = HKDF-SHA256(ikm = root ‖ ss_x25519 ‖ ss_mlkem, salt = SHA-256(PQInit ‖ PQAck), info = "cuven/v4")
//
// and carry the session's envelopes with a version 3 codec of k. The static key authenticates the exchange (only
// a key holder can seal PQInit or PQAck, so a holder of rk can also act as an active man in the middle, as it
// always could); k stays secret against a passive recorder who later learns rk unless both X25519 and ML-KEM-768
// are broken, and against a quantum recorder unless ML-KEM-768 is. The salt binds k to the exact exchange. This
// protects the envelope layer (what the relay key hid); the inner WireGuard is still classical X25519 plus its
// static pre-shared key until I12b rotates that key. Nothing is stored: the client and the relay keep k in memory for the
// session only. Old relays refuse kind 5 like any unknown kind: the envelope is dropped after decryption, before
// any session or nonce state is touched, so a client simply sees no PQAck.

const (
	// PQInitSize is the payload of a PQInit envelope: an X25519 public key and an ML-KEM-768 encapsulation key.
	PQInitSize = 32 + mlkem.EncapsulationKeySize768
	// PQAckSize is the payload of a PQAck envelope: the first pqEchoSize bytes of SHA-256(PQInit payload), an
	// X25519 public key and an ML-KEM-768 ciphertext. The echo lets a client ignore an ack for another PQInit.
	PQAckSize = pqEchoSize + 32 + mlkem.CiphertextSize768
	// PQInitFragmentSize is the payload of one PQInit envelope: a fragment index (0 or 1) and half of the
	// PQInitSize bytes. Two envelopes carry one PQInit, so each fits a 1232-byte path (ROADMAP16 §1.4).
	PQInitFragmentSize = 1 + PQInitSize/2
	// PQInitWire and PQAckWire are the envelope sizes the exchange is sealed at: unpadded, both within a
	// 1232-byte path.
	PQInitWire = PQInitFragmentSize + v3Overhead
	PQAckWire  = PQAckSize + v3Overhead

	pqEchoSize = 16

	pqLabel = "cuven/v4"
)

var errPQ = errors.New("invalid Cuven post-quantum exchange")

// pqRoot derives the static half of the hybrid schedule from a relay key.
func pqRoot(key []byte) ([KeySize]byte, error) {
	var root [KeySize]byte
	derived, err := hkdf.Key(sha256.New, key, nil, pqLabel, KeySize)
	if err != nil {
		return root, err
	}
	copy(root[:], derived)
	clear(derived)
	return root, nil
}

// PQInitiator is the client half of one exchange. It is not safe for concurrent use. Finish drops its private
// keys (the Go APIs cannot zero them; they are garbage collected).
type PQInitiator struct {
	x       *ecdh.PrivateKey
	dk      *mlkem.DecapsulationKey768
	payload [PQInitSize]byte
	done    bool
}

// NewPQInitiator draws fresh X25519 and ML-KEM-768 keys.
func NewPQInitiator() (*PQInitiator, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	p := &PQInitiator{x: x, dk: dk}
	copy(p.payload[:32], x.PublicKey().Bytes())
	copy(p.payload[32:], dk.EncapsulationKey().Bytes())
	return p, nil
}

// Payload returns the whole PQInit (PQInitSize bytes); Fragments splits it into the two envelope payloads.
func (p *PQInitiator) Payload() []byte { return p.payload[:] }

// Fragments returns the payloads of the two PQInit envelopes.
func (p *PQInitiator) Fragments() [2][]byte { return PQInitFragments(p.payload[:]) }

// PQInitFragments splits a PQInit into its two envelope payloads.
func PQInitFragments(init []byte) [2][]byte {
	half := PQInitSize / 2
	return [2][]byte{append([]byte{0}, init[:half]...), append([]byte{1}, init[half:]...)}
}

// Answers reports whether ack echoes this initiator's PQInit. A PQAck that does not is for another exchange (a
// replay, or another client's) and is ignored without ending this one.
func (p *PQInitiator) Answers(ack []byte) bool {
	echo := pqEcho(p.payload[:])
	return len(ack) == PQAckSize && subtle.ConstantTimeCompare(ack[:pqEchoSize], echo[:]) == 1
}

// Finish completes the exchange with the payload of the relay's PQAck, which static (the codec of the relay key
// that sealed PQInit) has opened, and returns the session codec. It succeeds once; the private keys are dropped.
func (p *PQInitiator) Finish(static *Codec, ack []byte) (*Codec, error) {
	if p.done || static == nil || !static.pqReady || !p.Answers(ack) {
		return nil, errPQ
	}
	p.done = true
	x, dk := p.x, p.dk
	p.x, p.dk = nil, nil
	body := ack[pqEchoSize:]
	peer, err := ecdh.X25519().NewPublicKey(body[:32])
	if err != nil {
		return nil, errPQ
	}
	ssX, err := x.ECDH(peer)
	if err != nil {
		return nil, errPQ
	}
	defer clear(ssX)
	ssM, err := dk.Decapsulate(body[32:])
	if err != nil {
		return nil, errPQ
	}
	defer clear(ssM)
	return pqSessionCodec(static, ssX, ssM, p.payload[:], ack)
}

// RespondPQ is the relay half: given the payload of a PQInit that static opened, it returns the PQAck payload and
// the session codec.
func RespondPQ(static *Codec, init []byte) (ack []byte, session *Codec, err error) {
	if static == nil || !static.pqReady || len(init) != PQInitSize {
		return nil, nil, errPQ
	}
	peer, err := ecdh.X25519().NewPublicKey(init[:32])
	if err != nil {
		return nil, nil, errPQ
	}
	ek, err := mlkem.NewEncapsulationKey768(init[32:])
	if err != nil {
		return nil, nil, errPQ
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := x.ECDH(peer)
	if err != nil {
		// An all-zero shared secret (a low-order point) is refused.
		return nil, nil, errPQ
	}
	defer clear(ssX)
	ssM, ciphertext := ek.Encapsulate()
	defer clear(ssM)
	ack = make([]byte, PQAckSize)
	echo := pqEcho(init)
	copy(ack, echo[:])
	copy(ack[pqEchoSize:], x.PublicKey().Bytes())
	copy(ack[pqEchoSize+32:], ciphertext)
	session, err = pqSessionCodec(static, ssX, ssM, init, ack)
	if err != nil {
		return nil, nil, err
	}
	return ack, session, nil
}

func pqEcho(init []byte) [pqEchoSize]byte {
	sum := sha256.Sum256(init)
	return [pqEchoSize]byte(sum[:pqEchoSize])
}

// pqSessionCodec derives k and returns its version 3 codec, with static's size policy.
func pqSessionCodec(static *Codec, ssX, ssM, init, ack []byte) (*Codec, error) {
	k, err := pqSessionKey(static.pqRoot[:], ssX, ssM, init, ack)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	session, err := NewCodecVersion(k, Version3)
	if err != nil {
		return nil, err
	}
	session.policy, session.now, session.pqSession = static.policy, static.now, true
	// A session key is not a relay key: it starts no exchange of its own.
	clear(session.pqRoot[:])
	session.pqReady = false
	return session, nil
}

// pqSessionKey is the combiner: k = HKDF(root ‖ ssX ‖ ssM, SHA-256(init ‖ ack), "cuven/v4").
func pqSessionKey(root, ssX, ssM, init, ack []byte) ([]byte, error) {
	if len(root) != KeySize || len(ssX) != 32 || len(ssM) != mlkem.SharedKeySize ||
		len(init) != PQInitSize || len(ack) != PQAckSize {
		return nil, errPQ
	}
	var zero [32]byte
	if subtle.ConstantTimeCompare(ssX, zero[:]) == 1 {
		return nil, errPQ
	}
	ikm := make([]byte, 0, len(root)+len(ssX)+len(ssM))
	ikm = append(append(append(ikm, root...), ssX...), ssM...)
	defer clear(ikm)
	transcript := sha256.New()
	transcript.Write(init)
	transcript.Write(ack)
	return hkdf.Key(sha256.New, ikm, transcript.Sum(nil), pqLabel, KeySize)
}

// PQSession reports whether c is the session codec of a post-quantum exchange.
func (c *Codec) PQSession() bool { return c.pqSession }
