// Package pqpsk is DESIGN15 I12b's wire format and key schedule (WP-PQ, 实验性): in-house post-quantum rotation of
// a WireGuard peer's pre-shared key, in the Rosenpass and Mullvad class.
//
// Over an HTTPS carrier connection, on a path derived from the relay key, the client sends an ML-KEM-768
// encapsulation key and a proof
//
//	K     = HKDF-SHA256(ikm = DH(device static, server static), salt = EKM, info = "cuven/pq-psk/proof")
//	proof = HMAC-SHA256(K, op ‖ device public key ‖ ek)
//
// where EKM is the TLS exporter "EXPORTER-Cuven-PQ-PSK" of that connection. The relay passes the request and EKM
// to the root enrollment helper, which knows the server's private key and the peer's static pre-shared key. The
// helper checks the proof, encapsulates to ek and sets the peer's pre-shared key to
//
//	PSK' = HKDF-SHA256(ikm = ss ‖ static PSK ‖ DH, salt = SHA-256(ek ‖ ct), info = "cuven/pq-psk")
//
// through a pipe (never a file), and returns ct; the client decapsulates, derives the same PSK' and sets it on its
// own WireGuard device. PSK' lives only in the kernel and in the extension's memory. An attacker who records the
// tunnel and later learns the static PSK and both WireGuard keys still needs ss, so the inner WireGuard gains
// forward secrecy under ML-KEM-768. The static PSK stays in the mix, so a broken ML-KEM never makes it weaker
// than today.
//
// Nothing on the wire says which key a client holds (Cuven-Client's pqe= stays zero). A client returns its peer to
// the static key with an explicit OpRevert request, under the same proof; a client that cannot (it lost PSK', or
// left) is covered by the helper's stale sweep, which restores the static key of any peer on a rotated key that
// has gone without a handshake for some minutes, so the client can always reconnect with the static key.
package pqpsk

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

// Operations.
const (
	// OpRotate asks for a new PSK'.
	OpRotate byte = 1
	// OpRevert asks the helper to restore the peer's static pre-shared key, for a client that lost PSK' (its
	// extension restarted) or turned the switch off.
	OpRevert byte = 2
)

// Sizes.
const (
	KeySize       = 32
	ProofSize     = 32
	EKMSize       = 32
	EKSize        = mlkem.EncapsulationKeySize768
	CTSize        = mlkem.CiphertextSize768
	RotateSize    = 1 + KeySize + EKSize + ProofSize // A rotation request body.
	RevertSize    = 1 + KeySize + ProofSize          // A revert request body.
	ExporterLabel = "EXPORTER-Cuven-PQ-PSK"
	proofLabel    = "cuven/pq-psk/proof"
	pskLabel      = "cuven/pq-psk"
)

var errFormat = errors.New("pqpsk: invalid request")

// Request is a parsed request body.
type Request struct {
	Op     byte
	Device [KeySize]byte // The device's WireGuard public key.
	EK     []byte        // OpRotate only.
	Proof  [ProofSize]byte
}

// Encode returns the request body.
func (r Request) Encode() []byte {
	body := make([]byte, 0, RotateSize)
	body = append(append(body, r.Op), r.Device[:]...)
	if r.Op == OpRotate {
		body = append(body, r.EK...)
	}
	return append(body, r.Proof[:]...)
}

// ParseRequest parses a request body of exactly RotateSize or RevertSize bytes.
func ParseRequest(body []byte) (Request, error) {
	var r Request
	switch {
	case len(body) == RotateSize && body[0] == OpRotate:
		r.EK = append([]byte(nil), body[1+KeySize:1+KeySize+EKSize]...)
	case len(body) == RevertSize && body[0] == OpRevert:
	default:
		return Request{}, errFormat
	}
	r.Op = body[0]
	copy(r.Device[:], body[1:1+KeySize])
	copy(r.Proof[:], body[len(body)-ProofSize:])
	return r, nil
}

// signed is the message the proof covers.
func (r Request) signed() []byte {
	return append(append([]byte{r.Op}, r.Device[:]...), r.EK...)
}

// DH returns X25519(private, public) of two WireGuard keys; an all-zero result is refused.
func DH(private, public []byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

func proofKey(dh, ekm []byte) ([]byte, error) {
	if len(dh) != KeySize || len(ekm) != EKMSize {
		return nil, errFormat
	}
	return hkdf.Key(sha256.New, dh, ekm, proofLabel, KeySize)
}

// Sign sets r.Proof from the DH secret of the two WireGuard keys and the connection's EKM.
func (r *Request) Sign(dh, ekm []byte) error {
	key, err := proofKey(dh, ekm)
	if err != nil {
		return err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(r.signed())
	copy(r.Proof[:], mac.Sum(nil))
	return nil
}

// Verify checks r.Proof in constant time.
func (r Request) Verify(dh, ekm []byte) bool {
	key, err := proofKey(dh, ekm)
	if err != nil {
		return false
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(r.signed())
	return hmac.Equal(mac.Sum(nil), r.Proof[:])
}

// DerivePSK is the combiner: PSK' = HKDF(ss ‖ static ‖ dh, SHA-256(ek ‖ ct), "cuven/pq-psk"). static is the peer's
// static pre-shared key, or nil for a peer without one (zeros).
func DerivePSK(ss, static, dh, ek, ct []byte) ([]byte, error) {
	if len(ss) != mlkem.SharedKeySize || len(dh) != KeySize || len(ek) != EKSize || len(ct) != CTSize ||
		(static != nil && len(static) != KeySize) {
		return nil, errFormat
	}
	ikm := make([]byte, 0, 3*KeySize)
	ikm = append(ikm, ss...)
	if static == nil {
		ikm = append(ikm, make([]byte, KeySize)...)
	} else {
		ikm = append(ikm, static...)
	}
	ikm = append(ikm, dh...)
	defer clear(ikm)
	transcript := sha256.New()
	transcript.Write(ek)
	transcript.Write(ct)
	return hkdf.Key(sha256.New, ikm, transcript.Sum(nil), pskLabel, KeySize)
}

// Encapsulate is the helper's half for a verified rotation: it returns ct and PSK'.
func Encapsulate(req Request, static, dh []byte) (ct, psk []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(req.EK)
	if err != nil {
		return nil, nil, errFormat
	}
	ss, ct := ek.Encapsulate()
	defer clear(ss)
	psk, err = DerivePSK(ss, static, dh, req.EK, ct)
	if err != nil {
		return nil, nil, err
	}
	return ct, psk, nil
}

// Rotation is the client half of one rotation.
type Rotation struct {
	dk  *mlkem.DecapsulationKey768
	req Request
}

// NewRotation draws an ML-KEM-768 key and signs the request for device with dh (DH(device private, server
// public)) and the connection's ekm.
func NewRotation(device [KeySize]byte, dh, ekm []byte) (*Rotation, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	r := &Rotation{dk: dk, req: Request{Op: OpRotate, Device: device, EK: dk.EncapsulationKey().Bytes()}}
	if err := r.req.Sign(dh, ekm); err != nil {
		return nil, err
	}
	return r, nil
}

// Body returns the request body.
func (r *Rotation) Body() []byte { return r.req.Encode() }

// Finish decapsulates the relay's answer and returns PSK'.
func (r *Rotation) Finish(ct, static, dh []byte) ([]byte, error) {
	if r.dk == nil || len(ct) != CTSize {
		return nil, errFormat
	}
	dk := r.dk
	r.dk = nil
	ss, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, errFormat
	}
	defer clear(ss)
	return DerivePSK(ss, static, dh, r.req.EK, ct)
}

// RevertRequest signs a revert request for device.
func RevertRequest(device [KeySize]byte, dh, ekm []byte) ([]byte, error) {
	r := Request{Op: OpRevert, Device: device}
	if err := r.Sign(dh, ekm); err != nil {
		return nil, err
	}
	return r.Encode(), nil
}

// Equal compares two keys in constant time.
func Equal(a, b []byte) bool { return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1 }
