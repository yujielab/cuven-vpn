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
// a key holder can seal PQInit or PQAck); k stays secret against an attacker who later learns rk unless both
// X25519 and ML-KEM-768 are broken, and against a quantum attacker who records today unless ML-KEM-768 is. The
// salt binds k to the exact exchange. Nothing is stored: the client and the relay keep k in memory for the
// session only. Old relays refuse kind 5 like any unknown kind: the envelope is dropped after decryption, before
// any session or nonce state is touched, so a client simply sees no PQAck.

const (
	// PQInitSize is the payload of a PQInit envelope: an X25519 public key and an ML-KEM-768 encapsulation key.
	PQInitSize = 32 + mlkem.EncapsulationKeySize768
	// PQAckSize is the payload of a PQAck envelope: an X25519 public key and an ML-KEM-768 ciphertext.
	PQAckSize = 32 + mlkem.CiphertextSize768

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

// PQInitiator is the client half of one exchange. It is not safe for concurrent use; Finish clears it.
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

// Payload returns the PQInit payload to seal under the static codec.
func (p *PQInitiator) Payload() []byte { return p.payload[:] }

// Finish completes the exchange with the payload of the relay's PQAck, which static (the codec of the relay key
// that sealed PQInit) has opened, and returns the session codec. It can be called once; the private keys are
// dropped either way.
func (p *PQInitiator) Finish(static *Codec, ack []byte) (*Codec, error) {
	if p.done || static == nil || !static.pqReady || len(ack) != PQAckSize {
		return nil, errPQ
	}
	p.done = true
	x, dk := p.x, p.dk
	p.x, p.dk = nil, nil
	peer, err := ecdh.X25519().NewPublicKey(ack[:32])
	if err != nil {
		return nil, errPQ
	}
	ssX, err := x.ECDH(peer)
	if err != nil {
		return nil, errPQ
	}
	defer clear(ssX)
	ssM, err := dk.Decapsulate(ack[32:])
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
	copy(ack[:32], x.PublicKey().Bytes())
	copy(ack[32:], ciphertext)
	session, err = pqSessionCodec(static, ssX, ssM, init, ack)
	if err != nil {
		return nil, nil, err
	}
	return ack, session, nil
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
