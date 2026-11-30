// Package cuvenpayload encodes and decodes the CUVEN1 text carried by the QR
// code that configures a Cuven WG client (WireGuard over the Cuven HTTPS/3
// relay).
//
// The text is "CUVEN1:" followed by the unpadded base64url encoding of a
// compact UTF-8 JSON object, at most MaxLength bytes in total. The object holds
// the client's WireGuard private key, the preshared key and the relay key, so
// the text is as secret as those keys. Errors never contain field values.
package cuvenpayload

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// Prefix starts every payload text.
	Prefix = "CUVEN1:"
	// MaxLength is the largest accepted payload text in bytes, prefix included.
	MaxLength = 2048
	// Version is the only supported value of the "v" field.
	Version = 1
	// TypeWireGuard is the only supported value of the "t" field: Cuven WG
	// over HTTPS/3.
	TypeWireGuard = "wg"
)

// ErrInvalid is wrapped by every error that Encode, Decode and Validate return.
var ErrInvalid = errors.New("invalid Cuven QR payload")

// FieldError is the error type of Encode, Decode and Validate. It wraps
// ErrInvalid and never contains a field value.
type FieldError struct {
	// Key is the JSON key of the offending field, or empty when the error
	// concerns the text as a whole.
	Key string
	// Reason describes the problem without the field's value.
	Reason string
}

func (e *FieldError) Error() string {
	if e.Key == "" {
		return ErrInvalid.Error() + ": " + e.Reason
	}
	return fmt.Sprintf("%s: %q %s", ErrInvalid, e.Key, e.Reason)
}

func (e *FieldError) Unwrap() error { return ErrInvalid }

// Payload is one Cuven WG client configuration. The JSON names are the keys
// of the encoded object, which Encode writes in field order. An empty optional
// field is absent from the encoding.
type Payload struct {
	// Version must be 1.
	Version int `json:"v"`
	// Type must be "wg".
	Type string `json:"t"`
	// Name is an optional display name of 1 to 32 characters from
	// A-Z, a-z, 0-9, '.', '_' and '-'.
	Name string `json:"n,omitempty"`
	// Host is the relay's numeric IPv4 or IPv6 address, without brackets or
	// zone.
	Host string `json:"h"`
	// Port is the relay's UDP port.
	Port int `json:"p"`
	// ServerName is the optional TLS server name: a lowercase DNS name.
	// It is present when the relay has a certificate from a public CA.
	ServerName string `json:"sni,omitempty"`
	// CertificatePin is the optional SHA-256 of the DER encoding of the
	// relay's leaf certificate as 64 lowercase hexadecimal digits. When set,
	// it alone authenticates the relay. ServerName, CertificatePin or both
	// must be set.
	CertificatePin string `json:"pin,omitempty"`
	// PrivateKey is the client's WireGuard private key. It and the other keys
	// are 32 nonzero bytes in padded standard base64 (44 characters).
	PrivateKey string `json:"k"`
	// PeerPublicKey is the server's WireGuard public key.
	PeerPublicKey string `json:"pk"`
	// PresharedKey is the optional WireGuard preshared key.
	PresharedKey string `json:"psk,omitempty"`
	// RelayKey is the Cuven relay (envelope) key.
	RelayKey string `json:"rk"`
	// Addresses holds one or two tunnel addresses "ip/prefix", at most one
	// per address family.
	Addresses []string `json:"a"`
}

// String describes p without its secret keys.
func (p Payload) String() string {
	return fmt.Sprintf("cuvenpayload.Payload{v:%d t:%q n:%q h:%q p:%d sni:%q pin:%q k:%s pk:%q psk:%s rk:%s a:%q}",
		p.Version, p.Type, p.Name, p.Host, p.Port, p.ServerName, p.CertificatePin,
		redacted(p.PrivateKey), p.PeerPublicKey, redacted(p.PresharedKey), redacted(p.RelayKey), p.Addresses)
}

// GoString describes p without its secret keys.
func (p Payload) GoString() string { return p.String() }

func redacted(secret string) string {
	if secret == "" {
		return `""`
	}
	return "<redacted>"
}

// Encode validates p and returns its payload text.
func Encode(p Payload) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", fieldError("", "cannot be encoded as JSON")
	}
	defer clear(data)
	text := Prefix + base64.RawURLEncoding.EncodeToString(data)
	if len(text) > MaxLength {
		return "", fieldError("", fmt.Sprintf("text is longer than %d bytes", MaxLength))
	}
	return text, nil
}

// Decode parses and validates a payload text. It accepts only the exact
// format: no surrounding white space, no base64 padding, no unknown or
// duplicate keys and no JSON value of the wrong type.
func Decode(text string) (Payload, error) {
	var p Payload
	if len(text) > MaxLength {
		return p, fieldError("", fmt.Sprintf("text is longer than %d bytes", MaxLength))
	}
	body, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		return p, fieldError("", "text does not start with "+Prefix)
	}
	if body == "" {
		return p, fieldError("", "text has no content after the prefix")
	}
	// The decoder skips line breaks, so the alphabet is checked first.
	for i := range len(body) {
		if !isBase64URL(body[i]) {
			return p, fieldError("", "content is not unpadded base64url")
		}
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(body)
	defer clear(data)
	if err != nil {
		return p, fieldError("", "content is not unpadded base64url")
	}
	// encoding/json would replace invalid UTF-8 instead of rejecting it.
	if !utf8.Valid(data) {
		return p, fieldError("", "content is not valid UTF-8")
	}
	present, err := parseObject(data, &p)
	if err != nil {
		return Payload{}, err
	}
	// Every present value must be valid, including empty optional strings.
	for _, key := range []string{"n", "sni", "pin", "psk"} {
		if present[key] && optionalValue(&p, key) == "" {
			return Payload{}, fieldError(key, "must not be empty when present")
		}
	}
	for _, key := range []string{"v", "t", "h", "p", "k", "pk", "rk", "a"} {
		if !present[key] {
			return Payload{}, fieldError(key, "is required")
		}
	}
	if err := p.Validate(); err != nil {
		return Payload{}, err
	}
	return p, nil
}

func optionalValue(p *Payload, key string) string {
	switch key {
	case "n":
		return p.Name
	case "sni":
		return p.ServerName
	case "pin":
		return p.CertificatePin
	case "psk":
		return p.PresharedKey
	}
	return ""
}

// parseObject reads one JSON object with known keys into p and reports which
// keys were present.
func parseObject(data []byte, p *Payload) (map[string]bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, fieldError("", "content is not a JSON object")
	}
	present := make(map[string]bool, 12)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, fieldError("", "content is not valid JSON")
		}
		key, ok := token.(string)
		if !ok {
			return nil, fieldError("", "content is not valid JSON")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, fieldError("", "content is not valid JSON")
		}
		known := true
		switch key {
		case "v":
			p.Version, err = decodeInteger(raw)
		case "t":
			p.Type, err = decodeString(raw)
		case "n":
			p.Name, err = decodeString(raw)
		case "h":
			p.Host, err = decodeString(raw)
		case "p":
			p.Port, err = decodeInteger(raw)
		case "sni":
			p.ServerName, err = decodeString(raw)
		case "pin":
			p.CertificatePin, err = decodeString(raw)
		case "k":
			p.PrivateKey, err = decodeString(raw)
		case "pk":
			p.PeerPublicKey, err = decodeString(raw)
		case "psk":
			p.PresharedKey, err = decodeString(raw)
		case "rk":
			p.RelayKey, err = decodeString(raw)
		case "a":
			p.Addresses, err = decodeStrings(raw)
		default:
			known = false
		}
		if !known {
			// The key is not echoed: it is attacker-chosen text.
			return nil, fieldError("", "content has an unknown key")
		}
		if present[key] {
			return nil, fieldError(key, "appears more than once")
		}
		present[key] = true
		if err != nil {
			return nil, fieldError(key, err.Error())
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, fieldError("", "content is not valid JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fieldError("", "content has data after the JSON object")
	}
	return present, nil
}

var (
	errNotInteger = errors.New("must be a JSON integer")
	errNotString  = errors.New("must be a JSON string")
	errNotArray   = errors.New("must be a JSON array of strings")
)

// decodeInteger accepts only a plain non-negative decimal integer literal of
// at most six digits: no sign, fraction or exponent.
func decodeInteger(raw json.RawMessage) (int, error) {
	if len(raw) == 0 || len(raw) > 6 || (raw[0] == '0' && len(raw) > 1) {
		return 0, errNotInteger
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, errNotInteger
		}
	}
	value, err := strconv.Atoi(string(raw))
	if err != nil {
		return 0, errNotInteger
	}
	return value, nil
}

func decodeString(raw json.RawMessage) (string, error) {
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", errNotString
	}
	return value, nil
}

func decodeStrings(raw json.RawMessage) ([]string, error) {
	var elements []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &elements) != nil {
		return nil, errNotArray
	}
	values := make([]string, 0, len(elements))
	for _, element := range elements {
		value, err := decodeString(element)
		if err != nil {
			return nil, errNotArray
		}
		values = append(values, value)
	}
	return values, nil
}

func isBase64URL(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

func fieldError(key, reason string) error {
	return &FieldError{Key: key, Reason: reason}
}

// Validate checks every field of p. Empty optional fields count as absent.
func (p Payload) Validate() error {
	if p.Version != Version {
		return fieldError("v", "must be 1")
	}
	if p.Type != TypeWireGuard {
		return fieldError("t", `must be "wg"`)
	}
	if p.Name != "" && !validName(p.Name) {
		return fieldError("n", "must be 1 to 32 characters from A-Z, a-z, 0-9, '.', '_' and '-'")
	}
	if !validHost(p.Host) {
		return fieldError("h", "must be a numeric IPv4 or IPv6 address without brackets or zone")
	}
	if p.Port < 1 || p.Port > 65535 {
		return fieldError("p", "must be a port from 1 to 65535")
	}
	if p.ServerName != "" && !ValidServerName(p.ServerName) {
		return fieldError("sni", "must be a lowercase DNS name")
	}
	if p.CertificatePin != "" && !validPin(p.CertificatePin) {
		return fieldError("pin", "must be 64 lowercase hexadecimal digits")
	}
	if p.ServerName == "" && p.CertificatePin == "" {
		return fieldError("", `"sni" or "pin" is required`)
	}
	for _, key := range []struct {
		name, value string
		optional    bool
	}{
		{"k", p.PrivateKey, false},
		{"pk", p.PeerPublicKey, false},
		{"psk", p.PresharedKey, true},
		{"rk", p.RelayKey, false},
	} {
		if key.optional && key.value == "" {
			continue
		}
		if !ValidKey(key.value) {
			return fieldError(key.name, "must be a 32-byte nonzero key in padded standard base64")
		}
	}
	if !validAddresses(p.Addresses) {
		return fieldError("a", "must hold one or two ip/prefix tunnel addresses, at most one per address family")
	}
	return nil
}

func validName(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Zone() == ""
}

// ValidServerName reports whether name is a lowercase DNS name of at most 253
// characters without a trailing dot, whose labels hold 1 to 63 characters
// from a-z, 0-9 and '-' and neither start nor end with '-'. The last label
// must not be all digits, so no IP address or other number passes.
func ValidServerName(name string) bool {
	if len(name) < 1 || len(name) > 253 {
		return false
	}
	allDigits := false
	for label := range strings.SplitSeq(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		allDigits = true
		for i := range len(label) {
			c := label[i]
			switch {
			case '0' <= c && c <= '9':
			case 'a' <= c && c <= 'z' || c == '-':
				allDigits = false
			default:
				return false
			}
		}
	}
	return !allDigits
}

func validPin(pin string) bool {
	if len(pin) != 64 {
		return false
	}
	for i := range len(pin) {
		if c := pin[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidKey reports whether key is 32 nonzero bytes in canonical padded
// standard base64, the format of wg genkey.
func ValidKey(key string) bool {
	if len(key) != base64.StdEncoding.EncodedLen(32) {
		return false
	}
	var decoded [33]byte
	defer clear(decoded[:])
	encoded := []byte(key)
	defer clear(encoded)
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], encoded)
	if err != nil || n != 32 {
		return false
	}
	var zero [32]byte
	return !bytes.Equal(decoded[:32], zero[:])
}

func validAddresses(addresses []string) bool {
	if len(addresses) < 1 || len(addresses) > 2 {
		return false
	}
	seen := map[bool]bool{}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address)
		if err != nil || prefix.Bits() < 1 {
			return false
		}
		ipv6 := prefix.Addr().Is6()
		if seen[ipv6] {
			return false
		}
		seen[ipv6] = true
	}
	return true
}
