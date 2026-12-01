package cuvenenroll

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

const (
	nonceSize = chacha20poly1305.NonceSize
	tagSize   = chacha20poly1305.Overhead
	// maxPlaintext bounds the sealed registration's plaintext.
	maxPlaintext = 512
)

var (
	errRegistration = errors.New("device enrollment: invalid registration")
	errSealed       = errors.New("device enrollment: the sealed registration cannot be opened")
)

// Registration is the sealed plaintext.
type Registration struct {
	Name         string         // <code>.<n>, CUVEN "n" rules
	Addresses    []netip.Prefix // 1–2, one per family, /32 and /128
	PresharedKey []byte         // 32
	RelayKey     []byte         // 32
}

type registrationJSON struct {
	V    int      `json:"v"`
	Name string   `json:"name"`
	A    []string `json:"a"`
	PSK  string   `json:"psk"`
	RK   string   `json:"rk"`
}

// Seal encrypts the device's registration for it; rand is crypto/rand.Reader outside tests.
// It refuses a registration that Open would refuse.
func Seal(sealKey []byte, kid [8]byte, x, dk []byte, r Registration, rand io.Reader) (string, error) {
	aead, aad, err := responseAEAD(sealKey, kid, x, dk)
	if err != nil {
		return "", err
	}
	plain := registrationJSON{
		V: 1, Name: r.Name, A: make([]string, len(r.Addresses)),
		PSK: base64.StdEncoding.EncodeToString(r.PresharedKey), RK: base64.StdEncoding.EncodeToString(r.RelayKey),
	}
	for i, address := range r.Addresses {
		plain.A[i] = address.String()
	}
	if err := validateRegistration(plain); err != nil {
		return "", err
	}
	plaintext, err := json.Marshal(plain)
	defer clear(plaintext)
	if err != nil || len(plaintext) > maxPlaintext {
		return "", errRegistration
	}
	sealed := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	if _, err := io.ReadFull(rand, sealed); err != nil {
		return "", err
	}
	sealed = aead.Seal(sealed, sealed[:nonceSize], plaintext, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decrypts and strictly parses a sealed registration: keys exactly v
// (1), name, a, psk and rk, without duplicates, at most 512 bytes, and every
// field valid.
func Open(sealKey []byte, kid [8]byte, x, dk []byte, sealed string) (Registration, error) {
	aead, aad, err := responseAEAD(sealKey, kid, x, dk)
	if err != nil {
		return Registration{}, err
	}
	if !validSealed(sealed) {
		return Registration{}, errSealed
	}
	data, _ := decodeBase64URL(sealed)
	if len(data) > nonceSize+maxPlaintext+tagSize {
		return Registration{}, errSealed
	}
	plaintext, err := aead.Open(nil, data[:nonceSize], data[nonceSize:], aad)
	defer clear(plaintext)
	if err != nil {
		return Registration{}, errSealed
	}
	o, err := parseObject(plaintext, []string{"v", "name", "a", "psk", "rk"}, nil)
	defer o.clear()
	if err != nil {
		return Registration{}, errSealed
	}
	var plain registrationJSON
	var ok [4]bool
	plain.Name, ok[0] = o.str("name")
	plain.A, ok[1] = o.strs("a")
	plain.PSK, ok[2] = o.str("psk")
	plain.RK, ok[3] = o.str("rk")
	if ok != [4]bool{true, true, true, true} || validateRegistration(plain) != nil {
		return Registration{}, errSealed
	}
	r := Registration{Name: plain.Name, Addresses: make([]netip.Prefix, len(plain.A))}
	for i, address := range plain.A {
		r.Addresses[i] = netip.MustParsePrefix(address)
	}
	r.PresharedKey, _ = base64.StdEncoding.DecodeString(plain.PSK)
	r.RelayKey, _ = base64.StdEncoding.DecodeString(plain.RK)
	return r, nil
}

// responseAEAD returns the cipher and the additional data of one response.
func responseAEAD(sealKey []byte, kid [8]byte, x, dk []byte) (cipher.AEAD, []byte, error) {
	if len(sealKey) != keySize || len(x) != keySize || len(dk) != keySize {
		return nil, nil, errKey
	}
	key, err := hkdf.Key(sha256.New, sealKey, x, infoResponse, keySize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, nil, err
	}
	aad := make([]byte, 0, len(sealedContext)+1+len(kid)+2*keySize)
	aad = append(aad, sealedContext...)
	aad = append(aad, 0)
	aad = append(aad, kid[:]...)
	aad = append(aad, x...)
	aad = append(aad, dk...)
	return aead, aad, nil
}

// validateRegistration checks a registration in its wire form. A
// registration and its code make a "wg" payload, so the payload's validators
// check the name, the keys and the addresses; the relay fields are
// placeholders. Each address must also be a host address in canonical form.
func validateRegistration(r registrationJSON) error {
	if r.Name == "" {
		return errRegistration
	}
	for _, address := range r.A {
		prefix, err := netip.ParsePrefix(address)
		if err != nil || prefix.String() != address || prefix.Addr().Is4In6() || prefix.Bits() != prefix.Addr().BitLen() {
			return errRegistration
		}
	}
	p := cuvenpayload.Payload{
		Version: cuvenpayload.Version, Type: cuvenpayload.TypeWireGuard, Name: r.Name,
		Host: "192.0.2.1", Port: 443, CertificatePin: strings.Repeat("0", 64),
		PrivateKey: r.RK, PeerPublicKey: r.RK, PresharedKey: r.PSK, RelayKey: r.RK, Addresses: r.A,
	}
	if r.PSK == "" || p.Validate() != nil {
		return errRegistration
	}
	return nil
}
