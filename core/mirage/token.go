// Package mirage is DESIGN14 P3's authenticator (X4): a device key hidden in a TLS ClientHello's client_random, so a
// relay can tell, before TLS, a Cuven device from anyone else and show everyone else an ordinary website.
//
// client_random = n ‖ t, 16 bytes each:
//
//	k_dev        = HKDF-SHA256(rk, info "cuven/mirage/v1") → k_pf (AES-256 key) ‖ k_mac (HMAC-SHA256 key)
//	n[1..15]     random
//	n[0]         = AES_{k_pf}(n[1..15] ‖ 0x00)[0]               a per-key prefilter, uniform without the key
//	t            = HMAC-SHA256(k_mac, "t" ‖ minute ‖ n ‖ SHA-256(hello′))[:16]
//
// hello′ is the ClientHello handshake message with client_random zeroed, truncated before the PSK binders (RFC 8446
// §4.2.11.2), so a valid token cannot be grafted onto a modified hello and binders, which depend on the random, are
// left out. minute is the Unix minute; the relay accepts ±2 minutes. Without k_dev the 32 bytes are uniformly random,
// as client_random is by specification, so the token is a no-op for relays without Mirage.
//
// Mirage never authenticates the server: the pin (or WebPKI in shape T) stays the client's only trust anchor, and the
// exporter-bound authorization, envelope keys and replay cache stay mandatory after TLS. Routing never depends on
// replay state: a replayed valid hello is routed like the original, and the replayer still cannot finish TLS.
package mirage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"time"
)

// Label is the HKDF info of k_dev (core/REGISTRY.md §6).
const Label = "cuven/mirage/v1"

// RandomSize is the size of a TLS client_random.
const RandomSize = 32

// Skew is how many minutes either side of the relay's clock a token is accepted.
const Skew = 2

// Key is one device key's Mirage keys.
type Key struct {
	pf  cipher.Block
	mac [32]byte
}

// NewKey derives the Mirage keys of a relay key rk (or of an enrollment code's secret k).
func NewKey(rk []byte) (*Key, error) {
	if len(rk) == 0 {
		return nil, errors.New("mirage: empty key")
	}
	material, err := hkdf.Key(sha256.New, rk, nil, Label, 64)
	if err != nil {
		return nil, err
	}
	defer clear(material)
	block, err := aes.NewCipher(material[:32])
	if err != nil {
		return nil, err
	}
	k := &Key{pf: block}
	copy(k.mac[:], material[32:])
	return k, nil
}

// prefilterByte returns the prefilter byte for n[1..15]. scratch (32 bytes) is reused across keys: arrays passed
// through cipher.Block's interface escape to the heap, so per-call arrays would cost two allocations per key.
func (k *Key) prefilterByte(tail []byte, scratch []byte) byte {
	in, out := scratch[:aes.BlockSize], scratch[aes.BlockSize:2*aes.BlockSize]
	copy(in[:15], tail)
	in[15] = 0
	k.pf.Encrypt(out, in)
	return out[0]
}

func (k *Key) tag(minute int64, n []byte, digest *[sha256.Size]byte) [16]byte {
	return k.tagWith(hmac.New(sha256.New, k.mac[:]), minute, n, digest)
}

// tagWith computes the tag with mac, a keyed HMAC that is reset first (so one HMAC serves all minutes of a check).
func (k *Key) tagWith(mac hash.Hash, minute int64, n []byte, digest *[sha256.Size]byte) [16]byte {
	mac.Reset()
	var head [9]byte
	head[0] = 't'
	binary.BigEndian.PutUint64(head[1:], uint64(minute))
	mac.Write(head[:])
	mac.Write(n)
	mac.Write(digest[:])
	var sum [sha256.Size]byte
	var t [16]byte
	copy(t[:], mac.Sum(sum[:0]))
	return t
}

// Minute returns the Unix minute of t.
func Minute(t time.Time) int64 { return t.Unix() / 60 }

// Random returns a client_random carrying the token for hello′'s digest (Digest) at time now; rand supplies n.
func (k *Key) Random(digest [sha256.Size]byte, now time.Time, rand io.Reader) ([RandomSize]byte, error) {
	var r [RandomSize]byte
	if _, err := io.ReadFull(rand, r[1:16]); err != nil {
		return r, err
	}
	r[0] = k.prefilterByte(r[1:16], make([]byte, 2*aes.BlockSize))
	t := k.tag(Minute(now), r[:16], &digest)
	copy(r[16:], t[:])
	return r, nil
}

// Passes reports whether random passes this key's prefilter (one AES block; 1 in 256 random values pass).
func (k *Key) Passes(random []byte) bool {
	return k.passes(random, make([]byte, 2*aes.BlockSize))
}

func (k *Key) passes(random, scratch []byte) bool {
	return len(random) == RandomSize && random[0] == k.prefilterByte(random[1:16], scratch)
}

// Valid reports whether random carries this key's token for digest within Skew minutes of now. It does not run the
// prefilter.
func (k *Key) Valid(random []byte, digest [sha256.Size]byte, now time.Time) bool {
	if len(random) != RandomSize {
		return false
	}
	minute := Minute(now)
	valid := false
	mac := hmac.New(sha256.New, k.mac[:])
	for d := int64(-Skew); d <= Skew; d++ {
		t := k.tagWith(mac, minute+d, random[:16], &digest)
		// Constant time per minute; the loop always runs all five.
		if hmac.Equal(t[:], random[16:]) {
			valid = true
		}
	}
	return valid
}
