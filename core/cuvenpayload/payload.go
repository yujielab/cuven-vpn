// Package cuvenpayload encodes and decodes the CUVEN1 text carried by the QR
// code that configures a Cuven WG client (WireGuard over the Cuven HTTPS/3
// relay), and the multi-device code with which each device registers its own
// keys.
//
// The text is "CUVEN1:" followed by the unpadded base64url encoding of a
// compact UTF-8 JSON object, at most MaxLength bytes in total. The "t" field
// selects the kind. A "wg" object holds the client's WireGuard private key,
// the preshared key and the relay key, and an "enroll" object holds the code
// secret, so either text is as secret as those keys. Errors never contain
// field values.
package cuvenpayload

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/yujielab/cuven-vpn/core/rome"
)

const (
	// Prefix starts every payload text.
	Prefix = "CUVEN1:"
	// MaxLength is the largest accepted payload text in bytes, prefix included.
	MaxLength = 2048
	// Version is the only supported value of the "v" field.
	Version = 1
	// TypeWireGuard is the "t" value of a Cuven WG client configuration:
	// Cuven WG over HTTPS/3.
	TypeWireGuard = "wg"
	// TypeEnroll is the "t" value of a multi-device code.
	TypeEnroll = "enroll"
)

// The keys each kind allows, in encoder order. allKeys is their union: any
// other key is unknown to every kind.
var (
	wireGuardKeys = []string{"v", "t", "n", "h", "ha", "p", "sni", "pin", "k", "pk", "psk", "rk", "a", "r"}
	enrollKeys    = []string{"v", "t", "n", "h", "ha", "p", "sni", "pin", "k", "pk", "r"}
	allKeys       = wireGuardKeys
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
	// HostAlternates holds up to two additional numeric relay addresses the
	// client may fail over to when Host is blocked, each the rules of Host, all
	// distinct from Host and one another. Optional and absent by default; an
	// app built before "ha" existed rejects a code that has it (unknown key),
	// so it is issued only to clients known to understand it. REL-A races the
	// full endpoint set, so the alternates give multi-address recovery in every
	// client mode (they stay numeric, which 高安全/智能 require).
	HostAlternates []string `json:"ha,omitempty"`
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
	// RomeLink is the optional "r", as EnrollPayload.RomeLink: a Cuven Rome
	// link that the same QR code imports (2-in-1).
	RomeLink string `json:"r,omitempty"`
}

// String describes p without its secret keys or Rome link.
func (p Payload) String() string {
	return fmt.Sprintf("cuvenpayload.Payload{v:%d t:%q n:%q h:%q ha:%q p:%d sni:%q pin:%q k:%s pk:%q psk:%s rk:%s a:%q r:%s}",
		p.Version, p.Type, p.Name, p.Host, p.HostAlternates, p.Port, p.ServerName, p.CertificatePin,
		redacted(p.PrivateKey), p.PeerPublicKey, redacted(p.PresharedKey), redacted(p.RelayKey), p.Addresses,
		redacted(p.RomeLink))
}

// GoString describes p without its secret keys.
func (p Payload) GoString() string { return p.String() }

func redacted(secret string) string {
	if secret == "" {
		return `""`
	}
	return "<redacted>"
}

// EnrollPayload is a multi-device code: every device that scans it registers
// its own keys. The JSON names are the keys of the encoded object, which
// EncodeEnroll writes in field order. An empty optional field is absent from
// the encoding. The fields other than CodeSecret follow the rules of the
// Payload fields of the same name.
//
// CodeSecret is as secret as a private key; String and GoString redact it.
type EnrollPayload struct {
	// Version must be 1.
	Version int `json:"v"`
	// Type must be "enroll".
	Type string `json:"t"`
	// Name is the optional display name of the code.
	Name string `json:"n,omitempty"`
	// Host is the relay's numeric IPv4 or IPv6 address.
	Host string `json:"h"`
	// HostAlternates holds up to two additional numeric relay addresses, as
	// Payload.HostAlternates. Optional; an app built before "ha" existed rejects
	// a code that has it (unknown key).
	HostAlternates []string `json:"ha,omitempty"`
	// Port is the relay's UDP and TCP port.
	Port int `json:"p"`
	// ServerName is the optional TLS server name.
	ServerName string `json:"sni,omitempty"`
	// CertificatePin is the optional leaf certificate pin. ServerName,
	// CertificatePin or both must be set.
	CertificatePin string `json:"pin,omitempty"`
	// CodeSecret is the code secret: 32 random nonzero bytes in padded
	// standard base64.
	CodeSecret string `json:"k"`
	// PeerPublicKey is the server's WireGuard public key.
	PeerPublicKey string `json:"pk"`
	// RomeLink is the optional "r": the full text of a Cuven Rome provisioning
	// link (ROME1:…, rome.ParseLink), so that one code imports both Solomon
	// and Rome. It holds the Rome user's private key. An app built before "r"
	// existed rejects a code that has it (unknown key).
	RomeLink string `json:"r,omitempty"`
}

// String describes p without its code secret or Rome link.
func (p EnrollPayload) String() string {
	return fmt.Sprintf("cuvenpayload.EnrollPayload{v:%d t:%q n:%q h:%q ha:%q p:%d sni:%q pin:%q k:%s pk:%q r:%s}",
		p.Version, p.Type, p.Name, p.Host, p.HostAlternates, p.Port, p.ServerName, p.CertificatePin,
		redacted(p.CodeSecret), p.PeerPublicKey, redacted(p.RomeLink))
}

// GoString describes p without its code secret.
func (p EnrollPayload) GoString() string { return p.String() }

// Encode validates p and returns its payload text.
func Encode(p Payload) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	return encodeObject(p)
}

// EncodeEnroll validates p and returns its payload text.
func EncodeEnroll(p EnrollPayload) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	return encodeObject(p)
}

func encodeObject(object any) (string, error) {
	data, err := json.Marshal(object)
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

// Decode parses and validates a "wg" payload text. It accepts only the exact
// format: no surrounding white space, no base64 padding, no unknown or
// duplicate keys and no JSON value of the wrong type. Any other kind, an
// "enroll" text included, gives a FieldError for "t".
func Decode(text string) (Payload, error) {
	fields, _, err := decodeFields(text, TypeWireGuard)
	defer fields.clear()
	if err != nil {
		return Payload{}, err
	}
	return decodeWireGuard(fields)
}

// DecodeEnroll parses and validates an "enroll" payload text with the rules
// of Decode. Any other kind gives a FieldError for "t".
func DecodeEnroll(text string) (EnrollPayload, error) {
	fields, _, err := decodeFields(text, TypeEnroll)
	defer fields.clear()
	if err != nil {
		return EnrollPayload{}, err
	}
	return decodeEnroll(fields)
}

// DecodeAny decodes either kind; the result is a Payload or an EnrollPayload
// value.
func DecodeAny(text string) (any, error) {
	fields, kind, err := decodeFields(text, "")
	defer fields.clear()
	if err != nil {
		return nil, err
	}
	if kind == TypeEnroll {
		p, err := decodeEnroll(fields)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	p, err := decodeWireGuard(fields)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// rawFields holds the members of a payload object by key, not yet
// interpreted.
type rawFields map[string]json.RawMessage

// clear overwrites every value, since some of them are keys.
func (f rawFields) clear() {
	for _, raw := range f {
		clear(raw)
	}
}

// decodeFields runs the steps both kinds share, in this order: the text, one
// flat JSON object without unknown or duplicate keys, "v", "t" and the key
// set of the kind. kind restricts "t" to one kind; empty allows both. It
// returns the members and the kind. The caller clears the members, which may
// be returned with an error.
func decodeFields(text, kind string) (rawFields, string, error) {
	if len(text) > MaxLength {
		return nil, "", fieldError("", fmt.Sprintf("text is longer than %d bytes", MaxLength))
	}
	body, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		return nil, "", fieldError("", "text does not start with "+Prefix)
	}
	if body == "" {
		return nil, "", fieldError("", "text has no content after the prefix")
	}
	// The decoder skips line breaks, so the alphabet is checked first.
	for i := range len(body) {
		if !isBase64URL(body[i]) {
			return nil, "", fieldError("", "content is not unpadded base64url")
		}
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(body)
	defer clear(data)
	if err != nil {
		return nil, "", fieldError("", "content is not unpadded base64url")
	}
	// encoding/json would replace invalid UTF-8 instead of rejecting it.
	if !utf8.Valid(data) {
		return nil, "", fieldError("", "content is not valid UTF-8")
	}
	fields, err := parseObject(data)
	if err != nil {
		return nil, "", err
	}
	raw, ok := fields["v"]
	if !ok {
		return fields, "", fieldError("v", "is required")
	}
	if version, err := decodeInteger(raw); err != nil {
		return fields, "", fieldError("v", err.Error())
	} else if version != Version {
		return fields, "", fieldError("v", "must be 1")
	}
	raw, ok = fields["t"]
	if !ok {
		return fields, "", fieldError("t", "is required")
	}
	found, err := decodeString(raw)
	switch {
	case err != nil:
		return fields, "", fieldError("t", err.Error())
	case kind != "" && found != kind:
		return fields, "", fieldError("t", fmt.Sprintf("must be %q", kind))
	case found != TypeWireGuard && found != TypeEnroll:
		return fields, "", fieldError("t", `must be "wg" or "enroll"`)
	}
	allowed := wireGuardKeys
	if found == TypeEnroll {
		allowed = enrollKeys
	}
	for _, key := range allKeys {
		if _, present := fields[key]; present && !slices.Contains(allowed, key) {
			return fields, "", fieldError(key, "is not allowed")
		}
	}
	return fields, found, nil
}

// decodeWireGuard decodes and validates the members of a "wg" object.
func decodeWireGuard(fields rawFields) (Payload, error) {
	var p Payload
	for _, key := range wireGuardKeys {
		raw, present := fields[key]
		if !present {
			continue
		}
		var err error
		switch key {
		case "v":
			p.Version, err = decodeInteger(raw)
		case "t":
			p.Type, err = decodeString(raw)
		case "n":
			p.Name, err = decodeString(raw)
		case "h":
			p.Host, err = decodeString(raw)
		case "ha":
			p.HostAlternates, err = decodeStrings(raw)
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
		case "r":
			p.RomeLink, err = decodeString(raw)
		}
		if err != nil {
			return Payload{}, fieldError(key, err.Error())
		}
	}
	// "ha" is optional; its joined value makes a present-but-empty "ha":[] fail as "must not be empty when present".
	optional := map[string]string{"n": p.Name, "sni": p.ServerName, "pin": p.CertificatePin, "psk": p.PresharedKey, "r": p.RomeLink, "ha": strings.Join(p.HostAlternates, ",")}
	if err := checkPresence(fields, wireGuardKeys, optional); err != nil {
		return Payload{}, err
	}
	if err := p.Validate(); err != nil {
		return Payload{}, err
	}
	return p, nil
}

// decodeEnroll decodes and validates the members of an "enroll" object.
func decodeEnroll(fields rawFields) (EnrollPayload, error) {
	var p EnrollPayload
	for _, key := range enrollKeys {
		raw, present := fields[key]
		if !present {
			continue
		}
		var err error
		switch key {
		case "v":
			p.Version, err = decodeInteger(raw)
		case "t":
			p.Type, err = decodeString(raw)
		case "n":
			p.Name, err = decodeString(raw)
		case "h":
			p.Host, err = decodeString(raw)
		case "ha":
			p.HostAlternates, err = decodeStrings(raw)
		case "p":
			p.Port, err = decodeInteger(raw)
		case "sni":
			p.ServerName, err = decodeString(raw)
		case "pin":
			p.CertificatePin, err = decodeString(raw)
		case "k":
			p.CodeSecret, err = decodeString(raw)
		case "pk":
			p.PeerPublicKey, err = decodeString(raw)
		case "r":
			p.RomeLink, err = decodeString(raw)
		}
		if err != nil {
			return EnrollPayload{}, fieldError(key, err.Error())
		}
	}
	// "ha" is optional; its joined value makes a present-but-empty "ha":[] fail as "must not be empty when present".
	optional := map[string]string{"n": p.Name, "sni": p.ServerName, "pin": p.CertificatePin, "r": p.RomeLink, "ha": strings.Join(p.HostAlternates, ",")}
	if err := checkPresence(fields, enrollKeys, optional); err != nil {
		return EnrollPayload{}, err
	}
	if err := p.Validate(); err != nil {
		return EnrollPayload{}, err
	}
	return p, nil
}

// checkPresence refuses a present optional member that is empty, since every
// present value must be valid, and then an absent required one. optional
// maps the optional keys to their decoded values; the other keys of keys are
// required.
func checkPresence(fields rawFields, keys []string, optional map[string]string) error {
	for _, key := range keys {
		if value, isOptional := optional[key]; isOptional && value == "" {
			if _, present := fields[key]; present {
				return fieldError(key, "must not be empty when present")
			}
		}
	}
	for _, key := range keys {
		if _, isOptional := optional[key]; !isOptional {
			if _, present := fields[key]; !present {
				return fieldError(key, "is required")
			}
		}
	}
	return nil
}

// parseObject reads one JSON object whose keys some kind knows and returns
// its members, not yet interpreted.
func parseObject(data []byte) (rawFields, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, fieldError("", "content is not a JSON object")
	}
	fields := make(rawFields, len(allKeys))
	fail := func(key, reason string) (rawFields, error) {
		fields.clear()
		return nil, fieldError(key, reason)
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fail("", "content is not valid JSON")
		}
		key, ok := token.(string)
		if !ok {
			return fail("", "content is not valid JSON")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return fail("", "content is not valid JSON")
		}
		if !slices.Contains(allKeys, key) {
			clear(raw)
			// The key is not echoed: it is attacker-chosen text.
			return fail("", "content has an unknown key")
		}
		if _, duplicate := fields[key]; duplicate {
			clear(raw)
			return fail(key, "appears more than once")
		}
		fields[key] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return fail("", "content is not valid JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fail("", "content has data after the JSON object")
	}
	return fields, nil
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
	if err := validateServer(p.Name, p.Host, p.Port, p.ServerName, p.CertificatePin); err != nil {
		return err
	}
	if !validHostAlternates(p.Host, p.HostAlternates) {
		return fieldError("ha", "must hold one or two numeric addresses, all distinct from \"h\" and one another")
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
	if p.RomeLink != "" && !ValidRomeLink(p.RomeLink) {
		return fieldError("r", "must be a valid "+rome.LinkPrefix+" link")
	}
	return nil
}

// Validate checks every field of p. Empty optional fields count as absent.
func (p EnrollPayload) Validate() error {
	if p.Version != Version {
		return fieldError("v", "must be 1")
	}
	if p.Type != TypeEnroll {
		return fieldError("t", `must be "enroll"`)
	}
	if err := validateServer(p.Name, p.Host, p.Port, p.ServerName, p.CertificatePin); err != nil {
		return err
	}
	if !validHostAlternates(p.Host, p.HostAlternates) {
		return fieldError("ha", "must hold one or two numeric addresses, all distinct from \"h\" and one another")
	}
	if !ValidKey(p.CodeSecret) {
		return fieldError("k", "must be a 32-byte nonzero key in padded standard base64")
	}
	if !ValidKey(p.PeerPublicKey) {
		return fieldError("pk", "must be a 32-byte nonzero key in padded standard base64")
	}
	if p.RomeLink != "" && !ValidRomeLink(p.RomeLink) {
		return fieldError("r", "must be a valid "+rome.LinkPrefix+" link")
	}
	return nil
}

// ValidRomeLink reports whether text is a Cuven Rome provisioning link that
// rome.ParseLink accepts. The decoded seed is cleared.
func ValidRomeLink(text string) bool {
	link, err := rome.ParseLink(text)
	clear(link.Seed[:])
	return err == nil
}

// validateServer checks the fields both kinds share: n, h, p, sni and pin.
func validateServer(name, host string, port int, serverName, pin string) error {
	if name != "" && !validName(name) {
		return fieldError("n", "must be 1 to 32 characters from A-Z, a-z, 0-9, '.', '_' and '-'")
	}
	if !validHost(host) {
		return fieldError("h", "must be a numeric IPv4 or IPv6 address without brackets or zone")
	}
	if port < 1 || port > 65535 {
		return fieldError("p", "must be a port from 1 to 65535")
	}
	if serverName != "" && !ValidServerName(serverName) {
		return fieldError("sni", "must be a lowercase DNS name")
	}
	if pin != "" && !validPin(pin) {
		return fieldError("pin", "must be 64 lowercase hexadecimal digits")
	}
	if serverName == "" && pin == "" {
		return fieldError("", `"sni" or "pin" is required`)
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

// validHostAlternates reports whether alts is a valid optional list of relay address alternates: empty (absent),
// or one or two numeric addresses (the rules of validHost), all distinct from host and one another. Distinctness
// is by parsed address, so "::1" and "0:0:0:0:0:0:0:1" count as the same.
func validHostAlternates(host string, alts []string) bool {
	if len(alts) == 0 {
		return true
	}
	if len(alts) > 2 {
		return false
	}
	primary, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	seen := map[netip.Addr]bool{primary: true}
	for _, a := range alts {
		addr, err := netip.ParseAddr(a)
		if err != nil || addr.Zone() != "" || seen[addr] {
			return false
		}
		seen[addr] = true
	}
	return true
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
