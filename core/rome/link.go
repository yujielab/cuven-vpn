package rome

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// LinkPrefix starts every provisioning link (spec §3).
const LinkPrefix = "ROME1:"

// MaxLinkLength bounds a link's text.
const MaxLinkLength = 2048

// Carrier bits of a link's "c" key.
const (
	CarrierQUIC = 1 // HTTP/3 over QUIC
	CarrierTCP  = 2 // HTTP/2 over TLS over TCP
)

// Link is a decoded provisioning link. Seed is secret: String and GoString never print it.
type Link struct {
	Name      string
	Hosts     []netip.Addr // Entrance addresses, tried in order: 1–8, numeric.
	Port      uint16
	SNI       string // Empty: no SNI, the address literal is the authority.
	Pin       []byte // SHA-256 of the leaf certificate; nil without a pin.
	KeyID     KeyID
	Seed      [SeedSize]byte
	ServerKey ed25519.PublicKey // Optional server signing key; nil without one.
	Carriers  int               // CarrierQUIC | CarrierTCP; 0 means both.
}

// PrivateKey returns the user's Ed25519 private key.
func (l *Link) PrivateKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(l.Seed[:]) }

// String describes the link without its secret.
func (l Link) String() string {
	return fmt.Sprintf("rome.Link{Name: %q, Hosts: %v, Port: %d, SNI: %q, pin: %t, KeyID: %x, seed: redacted}",
		l.Name, l.Hosts, l.Port, l.SNI, l.Pin != nil, l.KeyID[:])
}

// GoString is String.
func (l Link) GoString() string { return l.String() }

type linkJSON struct {
	V   int      `json:"v"`
	T   string   `json:"t"`
	N   string   `json:"n"`
	H   []string `json:"h"`
	P   int      `json:"p"`
	SNI string   `json:"sni,omitempty"`
	Pin string   `json:"pin,omitempty"`
	U   string   `json:"u"`
	K   string   `json:"k"`
	SPK string   `json:"spk,omitempty"`
	C   int      `json:"c,omitempty"`
}

var linkKeys = map[string]bool{"v": true, "t": true, "n": true, "h": true, "p": true, "sni": false, "pin": false,
	"u": true, "k": true, "spk": false, "c": false}

func linkError(field, reason string) error {
	if field == "" {
		return fmt.Errorf("%w link: %s", ErrInvalid, reason)
	}
	return fmt.Errorf("%w link: %q %s", ErrInvalid, field, reason)
}

// Encode returns the link's text.
func (l Link) Encode() (string, error) {
	if err := l.validate(); err != nil {
		return "", err
	}
	j := linkJSON{V: Version, T: "rome", N: l.Name, P: int(l.Port), SNI: l.SNI,
		U: base64.RawURLEncoding.EncodeToString(l.KeyID[:]), K: base64.RawURLEncoding.EncodeToString(l.Seed[:])}
	for _, h := range l.Hosts {
		j.H = append(j.H, h.String())
	}
	if l.Pin != nil {
		j.Pin = hex.EncodeToString(l.Pin)
	}
	if l.ServerKey != nil {
		j.SPK = base64.RawURLEncoding.EncodeToString(l.ServerKey)
	}
	if l.Carriers != 0 && l.Carriers != CarrierQUIC|CarrierTCP {
		j.C = l.Carriers
	}
	data, err := json.Marshal(j)
	if err != nil {
		return "", err
	}
	defer clear(data)
	text := LinkPrefix + base64.RawURLEncoding.EncodeToString(data)
	if len(text) > MaxLinkLength {
		return "", linkError("", fmt.Sprintf("is longer than %d bytes", MaxLinkLength))
	}
	return text, nil
}

func (l Link) validate() error {
	switch {
	case l.Name == "" || utf8.RuneCountInString(l.Name) > 64 || !utf8.ValidString(l.Name):
		return linkError("n", "must be 1–64 characters")
	case len(l.Hosts) == 0 || len(l.Hosts) > 8:
		return linkError("h", "must hold 1–8 addresses")
	case l.Port == 0:
		return linkError("p", "must be 1–65535")
	case l.SNI == "" && l.Pin == nil:
		return linkError("", "needs sni or pin")
	case l.Pin != nil && len(l.Pin) != 32:
		return linkError("pin", "must be 32 bytes")
	case l.ServerKey != nil && len(l.ServerKey) != PublicKeySize:
		return linkError("spk", "must be 32 bytes")
	case l.Carriers < 0 || l.Carriers > CarrierQUIC|CarrierTCP:
		return linkError("c", "must be 1, 2 or 3")
	}
	for _, h := range l.Hosts {
		if !h.IsValid() || h.Zone() != "" || h.Is4In6() {
			return linkError("h", "must hold plain IPv4 or IPv6 addresses")
		}
	}
	if l.SNI != "" && !validDNSName(l.SNI) {
		return linkError("sni", "must be a DNS name")
	}
	return nil
}

// ParseLink decodes and validates a link. It rejects unknown and duplicate keys and values of the wrong type.
func ParseLink(text string) (Link, error) {
	if len(text) > MaxLinkLength {
		return Link{}, linkError("", fmt.Sprintf("is longer than %d bytes", MaxLinkLength))
	}
	body, ok := strings.CutPrefix(text, LinkPrefix)
	if !ok || body == "" {
		return Link{}, linkError("", "does not start with "+LinkPrefix)
	}
	for i := range len(body) {
		c := body[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return Link{}, linkError("", "is not unpadded base64url")
		}
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(body)
	defer clear(data)
	if err != nil || !utf8.Valid(data) {
		return Link{}, linkError("", "is not unpadded base64url of UTF-8 JSON")
	}
	present, err := checkKeys(data)
	if err != nil {
		return Link{}, err
	}
	var j linkJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return Link{}, linkError("", "has a value of the wrong type")
	}
	defer func() { j.K = "" }()
	if j.V != Version {
		return Link{}, linkError("v", "must be 1")
	}
	if j.T != "rome" {
		return Link{}, linkError("t", `must be "rome"`)
	}
	l := Link{Name: j.N, SNI: j.SNI, Carriers: j.C}
	if j.P < 1 || j.P > 65535 {
		return Link{}, linkError("p", "must be 1–65535")
	}
	l.Port = uint16(j.P)
	for _, h := range j.H {
		addr, err := netip.ParseAddr(h)
		if err != nil {
			return Link{}, linkError("h", "must hold numeric addresses")
		}
		l.Hosts = append(l.Hosts, addr)
	}
	if j.Pin != "" {
		if len(j.Pin) != 64 || strings.ToLower(j.Pin) != j.Pin {
			return Link{}, linkError("pin", "must be 64 lowercase hex digits")
		}
		if l.Pin, err = hex.DecodeString(j.Pin); err != nil {
			return Link{}, linkError("pin", "must be 64 lowercase hex digits")
		}
	}
	if err := decodeFixed("u", j.U, l.KeyID[:]); err != nil {
		return Link{}, err
	}
	if err := decodeFixed("k", j.K, l.Seed[:]); err != nil {
		return Link{}, err
	}
	if j.SPK != "" {
		l.ServerKey = make(ed25519.PublicKey, PublicKeySize)
		if err := decodeFixed("spk", j.SPK, l.ServerKey); err != nil {
			return Link{}, err
		}
	}
	if present["c"] && j.C == 0 {
		return Link{}, linkError("c", "must be 1, 2 or 3")
	}
	if err := l.validate(); err != nil {
		clear(l.Seed[:])
		return Link{}, err
	}
	return l, nil
}

func decodeFixed(field, value string, dst []byte) error {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	defer clear(raw)
	if err != nil || len(raw) != len(dst) {
		return linkError(field, fmt.Sprintf("must be unpadded base64url of %d bytes", len(dst)))
	}
	copy(dst, raw)
	return nil
}

// checkKeys reads a flat JSON object, rejects duplicate keys, unknown keys and missing required keys, and returns the
// keys present.
func checkKeys(data []byte) (map[string]bool, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, linkError("", "is not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, linkError("", "is not a JSON object")
		}
		if _, known := linkKeys[key]; !known {
			return nil, linkError(key, "is not allowed")
		}
		if seen[key] {
			return nil, linkError(key, "appears twice")
		}
		seen[key] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, linkError(key, "is not valid JSON")
		}
		if string(raw) == "null" {
			return nil, linkError(key, "must not be null")
		}
		clear(raw)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, linkError("", "is not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, linkError("", "has data after the object")
	}
	for key, required := range linkKeys {
		if required && !seen[key] {
			return nil, linkError(key, "is required")
		}
	}
	return seen, nil
}

// validDNSName reports whether name is a lowercase DNS name of letters, digits and hyphens, with at least two labels.
func validDNSName(name string) bool {
	if len(name) > 253 || strings.HasSuffix(name, ".") {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
