package cuvenenroll

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"

	"golang.org/x/crypto/curve25519"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

const (
	// Salt is the HKDF salt of the values derived from a code secret.
	Salt = "cuven/enroll/v1"
	// The TLS 1.3 exporter labels (RFC 8446 §7.5), used without context.
	LabelAuthorization = "EXPORTER-Cuven-Enroll-Authorization"
	LabelHello         = "EXPORTER-Cuven-Enroll-Hello"
	LabelProof         = "EXPORTER-Cuven-Enroll-Proof"
	// MaxCodes is the most multi-device codes a server holds.
	MaxCodes = 64
)

// KeySize is the size of every key, secret and exporter value here.
const keySize = 32

// The HKDF info and HMAC labels.
const (
	infoRelayKey  = "relay key"
	infoEnrollKey = "enroll key"
	infoIdentity  = "device identity"
	labelKID      = "cuven/enroll-kid"
	labelPath     = "cuven/enroll-path"
	infoProof     = "cuven/enroll/v1 proof"
	infoSeal      = "cuven/enroll/v1 seal"
	infoResponse  = "cuven/enroll/v1 response"
	proofContext  = "cuven/enroll/v1 proof"
	sealedContext = "cuven/enroll/v1 sealed"
)

// Models are the accepted values of the model field.
var Models = []string{"iPhone", "iPad", "Mac", "Vision", "other"}

var (
	errSecret    = errors.New("device enrollment: the code secret must be 32 nonzero bytes")
	errKey       = errors.New("device enrollment: a key must be 32 bytes")
	errPublicKey = errors.New("device enrollment: invalid X25519 public key")
	errAgreement = errors.New("device enrollment: the key agreement produced no shared secret")
	errSession   = errors.New("device enrollment requires a complete TLS 1.3 session with ALPN h3 or h2")
)

// CodeKeys are the values derived from a code secret.
type CodeKeys struct {
	RelayKey   []byte // 32 bytes: routes and authorizes requests at the relay
	EnrollKey  []byte // 32 bytes: only the device and the root helper hold it
	KID        [8]byte
	IdentityID string // 32 lowercase hex digits: keychain account of the device key
}

// DeriveCode derives the code keys from a code secret of 32 nonzero bytes.
func DeriveCode(secret []byte) (CodeKeys, error) {
	if len(secret) != keySize || subtle.ConstantTimeCompare(secret, make([]byte, keySize)) == 1 {
		return CodeKeys{}, errSecret
	}
	relayKey, err := hkdf.Key(sha256.New, secret, []byte(Salt), infoRelayKey, keySize)
	if err != nil {
		return CodeKeys{}, err
	}
	enrollKey, err := hkdf.Key(sha256.New, secret, []byte(Salt), infoEnrollKey, keySize)
	if err != nil {
		return CodeKeys{}, err
	}
	identity, err := hkdf.Key(sha256.New, secret, []byte(Salt), infoIdentity, 16)
	if err != nil {
		return CodeKeys{}, err
	}
	return CodeKeys{RelayKey: relayKey, EnrollKey: enrollKey, KID: KID(relayKey), IdentityID: hex.EncodeToString(identity)}, nil
}

// KID returns the key ID of a code: the first 8 bytes of
// HMAC(relayKey, "cuven/enroll-kid").
func KID(relayKey []byte) [8]byte {
	var kid [8]byte
	copy(kid[:], mac(relayKey, []byte(labelKID)))
	return kid
}

// Path returns the request path of a code: "/" and 24 lowercase hex digits.
func Path(relayKey []byte) string {
	return "/" + hex.EncodeToString(mac(relayKey, []byte(labelPath))[:12])
}

// Authorization returns the bearer value of a request on the TLS session s:
// "Bearer " and 43 characters.
func Authorization(relayKey []byte, s cuventransport.TLSSession) (string, error) {
	value, err := exporterMAC(relayKey, s, LabelAuthorization)
	if err != nil {
		return "", err
	}
	return "Bearer " + value, nil
}

// Hello returns the relay's hello on the TLS session s: 43 characters that
// prove the relay knows the code relay key.
func Hello(relayKey []byte, s cuventransport.TLSSession) (string, error) {
	return exporterMAC(relayKey, s, LabelHello)
}

// ProofExporter returns the 32-byte exporter value x of the TLS session s, to
// which the proof and the sealed registration are bound.
func ProofExporter(s cuventransport.TLSSession) ([]byte, error) {
	return exporter(s, LabelProof)
}

func exporterMAC(relayKey []byte, s cuventransport.TLSSession, label string) (string, error) {
	if len(relayKey) != keySize {
		return "", errKey
	}
	material, err := exporter(s, label)
	if err != nil {
		return "", err
	}
	defer clear(material)
	return base64.RawURLEncoding.EncodeToString(mac(relayKey, material)), nil
}

// exporter returns 32 bytes of the TLS 1.3 exporter with label and no
// context. It requires a complete handshake with ALPN h3 or h2.
func exporter(s cuventransport.TLSSession, label string) ([]byte, error) {
	if !s.HandshakeComplete || s.Version != tls.VersionTLS13 || s.ExportKeyingMaterial == nil ||
		(s.NegotiatedProtocol != "h3" && s.NegotiatedProtocol != "h2") {
		return nil, errSession
	}
	material, err := s.ExportKeyingMaterial(label, nil, keySize)
	if err != nil || len(material) != keySize {
		return nil, errSession
	}
	return material, nil
}

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

// CanonicalPublicKey reports whether dk is 32 bytes with the top bit clear and u < 2^255-19.
func CanonicalPublicKey(dk []byte) bool {
	if len(dk) != keySize || dk[31]&0x80 != 0 {
		return false
	}
	// With the top bit clear, u >= 2^255-19 only for 0x7f ff…ff followed by
	// a low byte of at least 0xed (little-endian).
	if dk[31] != 0x7f || dk[0] < 0xed {
		return true
	}
	for _, b := range dk[1:31] {
		if b != 0xff {
			return true
		}
	}
	return false
}

// DH is X25519(privateKey, publicKey); it rejects a non-canonical public key and an all-zero result.
func DH(privateKey, publicKey []byte) ([]byte, error) {
	if len(privateKey) != keySize {
		return nil, errKey
	}
	if !CanonicalPublicKey(publicKey) {
		return nil, errPublicKey
	}
	shared, err := curve25519.X25519(privateKey, publicKey)
	if err != nil {
		return nil, errAgreement
	}
	if subtle.ConstantTimeCompare(shared, make([]byte, keySize)) == 1 {
		clear(shared)
		return nil, errAgreement
	}
	return shared, nil
}

// SessionKeys derives the proof key and the seal key from the shared secret
// of the device key and the server key, with the enroll key as salt.
func SessionKeys(dh, enrollKey []byte) (proofKey, sealKey []byte, err error) {
	if len(dh) != keySize || len(enrollKey) != keySize {
		return nil, nil, errKey
	}
	if proofKey, err = hkdf.Key(sha256.New, dh, enrollKey, infoProof, keySize); err != nil {
		return nil, nil, err
	}
	if sealKey, err = hkdf.Key(sha256.New, dh, enrollKey, infoSeal, keySize); err != nil {
		clear(proofKey)
		return nil, nil, err
	}
	return proofKey, sealKey, nil
}

// validModel reports whether model is empty or one of Models.
func validModel(model string) bool { return model == "" || slices.Contains(Models, model) }

// proofMAC returns the proof MAC, or nil when an input has the wrong size or
// model is not valid.
func proofMAC(proofKey []byte, kid [8]byte, x, dk []byte, model string) []byte {
	if len(proofKey) != keySize || len(x) != keySize || len(dk) != keySize || !validModel(model) {
		return nil
	}
	return mac(proofKey, []byte(proofContext), []byte{0}, kid[:], x, dk, []byte{byte(len(model))}, []byte(model))
}

// Proof returns the device's proof for one request: 43 characters. It
// returns "", which never verifies, when an input has the wrong size or
// model is not valid.
func Proof(proofKey []byte, kid [8]byte, x, dk []byte, model string) string {
	sum := proofMAC(proofKey, kid, x, dk, model)
	if sum == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(sum)
}

// VerifyProof reports in constant time whether proof is the device's proof for one request.
func VerifyProof(proofKey []byte, kid [8]byte, x, dk []byte, model, proof string) bool {
	got, ok := decodeMAC(proof)
	want := proofMAC(proofKey, kid, x, dk, model)
	return ok && want != nil && hmac.Equal(got, want)
}

// decodeMAC decodes a proof or hello: 43 characters of strict unpadded
// base64url holding 32 bytes.
func decodeMAC(value string) ([]byte, bool) {
	if len(value) != base64.RawURLEncoding.EncodedLen(keySize) {
		return nil, false
	}
	return decodeBase64URL(value)
}

// decodeBase64URL decodes strict unpadded base64url. Unlike the decoder
// alone, it refuses line breaks.
func decodeBase64URL(value string) ([]byte, bool) {
	for i := range len(value) {
		c := value[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return decoded, err == nil
}
