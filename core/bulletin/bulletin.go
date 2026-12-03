// Package bulletin is DESIGN15 I9's sealed endpoint bulletin (WP-BULLETIN, 实验性, owner decision D-27: built, not
// the default). When every address of a relay has failed for a while and the user turned on 失联时获取新地址, the
// client fetches one small object from the owner's store (Cloudflare R2), checks its signature, decrypts it with
// its own relay key and races the endpoints it lists. The relay's pin and the relay key still authenticate the
// relay at every new endpoint, so a forged bulletin can at most point at an address that fails.
//
// One object per device:
//
//	name   = hex(HMAC-SHA256(rk, "cuven/bulletin-name")[:16])
//	key    = HKDF-SHA256(rk, nil, "cuven/bulletin")
//	sealed = nonce(24) ‖ XChaCha20-Poly1305(key, nonce, body(1024), ad = name)
//	object = "CVB1" ‖ key id(8) ‖ sealed ‖ Ed25519(signer, "cuven/bulletin-sig/v1" ‖ name ‖ "CVB1" ‖ key id ‖ sealed)
//
// The body is version 1, seq, issued, expires (Unix seconds, at most 30 days apart), the endpoint count and the
// endpoints (family 4 or 6, address, port), zero-padded to 1024 bytes so every object has one size. The VPS seals
// (it holds the relay keys); the owner's computer signs with an offline key of its own (key id = SHA-256 of the
// public key, first 8 bytes) and uploads, overwriting in place: no history of addresses is kept anywhere.
package bulletin

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	magic        = "CVB1"
	keyIDSize    = 8
	bodySize     = 1024
	sealedSize   = chacha20poly1305.NonceSizeX + bodySize + chacha20poly1305.Overhead
	ObjectSize   = len(magic) + keyIDSize + sealedSize + ed25519.SignatureSize
	MaxEndpoints = 64
	// MaxLifetime bounds expires - issued.
	MaxLifetime = 30 * 24 * time.Hour
	// maxSkew is how far issued may lie in the future.
	maxSkew = 10 * time.Minute

	keyLabel  = "cuven/bulletin"
	nameLabel = "cuven/bulletin-name"
	sigLabel  = "cuven/bulletin-sig/v1"
	version   = 1
)

// Errors. Every rejection of an object is ErrInvalid or one of these, so a caller can tell a stale bulletin from
// a forged one in its diagnostics.
var (
	ErrInvalid  = errors.New("bulletin: invalid object")
	ErrUnsigned = errors.New("bulletin: not signed by a trusted key")
	ErrExpired  = errors.New("bulletin: expired or not yet valid")
	ErrRollback = errors.New("bulletin: older than one already seen")
)

// Bulletin is a decrypted, verified bulletin.
type Bulletin struct {
	Seq       uint64
	Issued    time.Time
	Expires   time.Time
	Endpoints []netip.AddrPort
}

// Name returns the object name of a relay key.
func Name(relayKey []byte) string {
	mac := hmac.New(sha256.New, relayKey)
	mac.Write([]byte(nameLabel))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func sealKey(relayKey []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, relayKey, nil, keyLabel, chacha20poly1305.KeySize)
}

// KeyID returns the key id of a signing key.
func KeyID(pub ed25519.PublicKey) [keyIDSize]byte {
	sum := sha256.Sum256(pub)
	return [keyIDSize]byte(sum[:keyIDSize])
}

// Seal encrypts b for the device of relayKey and returns the sealed part of the object (the VPS step).
func Seal(relayKey []byte, b Bulletin) ([]byte, error) {
	if len(b.Endpoints) == 0 || len(b.Endpoints) > MaxEndpoints || !b.Expires.After(b.Issued) ||
		b.Expires.Sub(b.Issued) > MaxLifetime || b.Seq == 0 {
		return nil, ErrInvalid
	}
	body := make([]byte, 0, bodySize)
	body = append(body, version)
	body = binary.BigEndian.AppendUint64(body, b.Seq)
	body = binary.BigEndian.AppendUint64(body, uint64(b.Issued.Unix()))
	body = binary.BigEndian.AppendUint64(body, uint64(b.Expires.Unix()))
	body = append(body, byte(len(b.Endpoints)))
	for _, e := range b.Endpoints {
		addr := e.Addr().Unmap()
		if !e.IsValid() || e.Port() == 0 || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, ErrInvalid
		}
		if addr.Is4() {
			body = append(body, 4)
		} else {
			body = append(body, 6)
		}
		body = append(body, addr.AsSlice()...)
		body = binary.BigEndian.AppendUint16(body, e.Port())
	}
	if len(body) > bodySize {
		return nil, ErrInvalid
	}
	body = body[:bodySize]
	key, err := sealKey(relayKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, chacha20poly1305.NonceSizeX, sealedSize)
	if _, err := rand.Read(sealed); err != nil {
		return nil, err
	}
	return aead.Seal(sealed, sealed[:chacha20poly1305.NonceSizeX], body, []byte(Name(relayKey))), nil
}

func signed(name string, keyID [keyIDSize]byte, sealed []byte) []byte {
	msg := make([]byte, 0, len(sigLabel)+len(name)+len(magic)+keyIDSize+len(sealed))
	msg = append(append(append(append(append(msg, sigLabel...), name...), magic...), keyID[:]...), sealed...)
	return msg
}

// Sign returns the object for name from a sealed part (the owner's step; the signer never sees a relay key).
func Sign(signer ed25519.PrivateKey, name string, sealed []byte) ([]byte, error) {
	if len(sealed) != sealedSize || len(name) != 32 {
		return nil, ErrInvalid
	}
	id := KeyID(signer.Public().(ed25519.PublicKey))
	object := make([]byte, 0, ObjectSize)
	object = append(append(append(object, magic...), id[:]...), sealed...)
	return append(object, ed25519.Sign(signer, signed(name, id, sealed))...), nil
}

// Verifier checks objects for one device. It keeps the highest seq it accepted, in memory only.
type Verifier struct {
	relayKey []byte
	trusted  []ed25519.PublicKey
	now      func() time.Time
	mu       sync.Mutex
	highest  uint64
}

// NewVerifier returns a verifier for relayKey that trusts the given signing keys. Without trusted keys every
// object is refused.
func NewVerifier(relayKey []byte, trusted []ed25519.PublicKey) *Verifier {
	return &Verifier{relayKey: append([]byte(nil), relayKey...), trusted: trusted, now: time.Now}
}

// Open verifies, decrypts and checks an object and records its seq.
func (v *Verifier) Open(object []byte) (Bulletin, error) {
	if len(object) != ObjectSize || string(object[:len(magic)]) != magic {
		return Bulletin{}, ErrInvalid
	}
	var id [keyIDSize]byte
	copy(id[:], object[len(magic):])
	sealed := object[len(magic)+keyIDSize : len(magic)+keyIDSize+sealedSize]
	signature := object[len(object)-ed25519.SignatureSize:]
	name := Name(v.relayKey)
	verified := false
	for _, pub := range v.trusted {
		if KeyID(pub) == id && ed25519.Verify(pub, signed(name, id, sealed), signature) {
			verified = true
			break
		}
	}
	if !verified {
		return Bulletin{}, ErrUnsigned
	}
	key, err := sealKey(v.relayKey)
	if err != nil {
		return Bulletin{}, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return Bulletin{}, err
	}
	body, err := aead.Open(nil, sealed[:chacha20poly1305.NonceSizeX], sealed[chacha20poly1305.NonceSizeX:], []byte(name))
	if err != nil || len(body) != bodySize || body[0] != version {
		return Bulletin{}, ErrInvalid
	}
	b, err := parseBody(body)
	if err != nil {
		return Bulletin{}, err
	}
	now := v.now()
	if now.After(b.Expires) || b.Issued.After(now.Add(maxSkew)) {
		return Bulletin{}, ErrExpired
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if b.Seq <= v.highest {
		return Bulletin{}, ErrRollback
	}
	v.highest = b.Seq
	return b, nil
}

func parseBody(body []byte) (Bulletin, error) {
	var b Bulletin
	b.Seq = binary.BigEndian.Uint64(body[1:9])
	b.Issued = time.Unix(int64(binary.BigEndian.Uint64(body[9:17])), 0)
	b.Expires = time.Unix(int64(binary.BigEndian.Uint64(body[17:25])), 0)
	count := int(body[25])
	if b.Seq == 0 || count == 0 || count > MaxEndpoints || !b.Expires.After(b.Issued) ||
		b.Expires.Sub(b.Issued) > MaxLifetime {
		return Bulletin{}, ErrInvalid
	}
	rest := body[26:]
	for range count {
		if len(rest) < 1 {
			return Bulletin{}, ErrInvalid
		}
		size := map[byte]int{4: 4, 6: 16}[rest[0]]
		if size == 0 || len(rest) < 1+size+2 {
			return Bulletin{}, ErrInvalid
		}
		addr, _ := netip.AddrFromSlice(rest[1 : 1+size])
		port := binary.BigEndian.Uint16(rest[1+size:])
		if port == 0 || !addr.IsGlobalUnicast() || addr.Is4In6() {
			return Bulletin{}, ErrInvalid
		}
		b.Endpoints = append(b.Endpoints, netip.AddrPortFrom(addr, port))
		rest = rest[1+size+2:]
	}
	for _, c := range rest {
		if c != 0 {
			return Bulletin{}, ErrInvalid
		}
	}
	return b, nil
}
