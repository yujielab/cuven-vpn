package modules

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// TrustedKey is a public key that may sign the module index.
type TrustedKey struct {
	// ID is KeyID(Public).
	ID     string
	Public ed25519.PublicKey
}

// pinnedKeys are the keys the app trusts, as key id and standard base64 public key. Rotation (modules/README.md):
// add the new key here and ship the app, sign the index with the new key, then remove the old key in a later
// release. The private keys never enter the repository.
var pinnedKeys = []struct{ id, public string }{
	// Bootstrap key, 2026-12-02.
	{"6b9d4cb2d0b9e093", "5KkT690wAyPQtUhEkcrPGkCYv59FQaB+hlSgDJHHJPE="},
}

// PinnedKeys returns the keys the app trusts. It panics if a pinned key is malformed, which the tests rule out.
func PinnedKeys() []TrustedKey {
	keys := make([]TrustedKey, 0, len(pinnedKeys))
	for _, pinned := range pinnedKeys {
		key, err := ParsePublicKey(pinned.public)
		if err != nil || KeyID(key) != pinned.id {
			panic("modules: malformed pinned key")
		}
		keys = append(keys, TrustedKey{ID: pinned.id, Public: key})
	}
	return keys
}

// KeyID returns the id of a public key: the first 8 bytes of its SHA-256, in hexadecimal.
func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:8])
}

// ParsePublicKey decodes a standard base64 Ed25519 public key.
func ParsePublicKey(text string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

// SignatureVersion is the version of the signature file format.
const SignatureVersion = 1

// Signature is the content of index.json.sig: a detached Ed25519 signature over the exact bytes of index.json and
// the id of the key that made it. It is JSON: {"v":1,"key":"<key id>","sig":"<standard base64>"}.
type Signature struct {
	V   int    `json:"v"`
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}

// Sign signs index with private and returns the signature file's content.
func Sign(private ed25519.PrivateKey, index []byte) []byte {
	sig := Signature{V: SignatureVersion, Key: KeyID(private.Public().(ed25519.PublicKey)), Sig: ed25519.Sign(private, index)}
	encoded, _ := json.Marshal(sig) // A struct of a string, an int and bytes cannot fail.
	return append(encoded, '\n')
}

// VerifySignature checks that signature is a valid signature over index by one of keys.
func VerifySignature(keys []TrustedKey, index, signature []byte) error {
	if len(signature) > MaxSignatureSize {
		return ErrTooLarge.with("签名文件")
	}
	var sig Signature
	if err := decodeStrict(signature, &sig); err != nil || sig.V != SignatureVersion || len(sig.Sig) != ed25519.SignatureSize {
		return ErrSignature.with("签名文件格式无效")
	}
	for _, key := range keys {
		if key.ID != sig.Key {
			continue
		}
		if !ed25519.Verify(key.Public, index, sig.Sig) {
			return ErrSignature
		}
		return nil
	}
	return ErrUnknownKey
}
