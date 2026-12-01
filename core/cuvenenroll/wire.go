package cuvenenroll

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

// ErrorCode is a wire or client error code of device enrollment.
type ErrorCode string

// The codes the relay and the helper send (§5.3).
const (
	ErrBadRequest    ErrorCode = "bad_request"
	ErrBadProof      ErrorCode = "bad_proof"
	ErrDeviceRevoked ErrorCode = "device_revoked"
	ErrConflict      ErrorCode = "conflict"
	ErrFull          ErrorCode = "full"
	ErrPoolFull      ErrorCode = "pool_full"
	ErrExpired       ErrorCode = "expired"
	ErrClosed        ErrorCode = "closed"
	ErrRevoked       ErrorCode = "revoked"
	ErrRateLimited   ErrorCode = "rate_limited"
	ErrBusy          ErrorCode = "busy"
	ErrServerError   ErrorCode = "server_error"
)

// The codes only the client reports; they never appear on the wire.
const (
	ErrNetwork     ErrorCode = "network"
	ErrTLS         ErrorCode = "tls"
	ErrPinMismatch ErrorCode = "pin_mismatch"
	ErrNotFound    ErrorCode = "not_found"
	ErrProtocol    ErrorCode = "protocol"
	ErrTimeout     ErrorCode = "timeout"
	ErrCancelled   ErrorCode = "cancelled"
)

// wireStatus maps every wire code to its HTTP status.
var wireStatus = map[ErrorCode]int{
	ErrBadRequest:    400,
	ErrBadProof:      403,
	ErrDeviceRevoked: 403,
	ErrConflict:      409,
	ErrFull:          409,
	ErrPoolFull:      409,
	ErrExpired:       410,
	ErrClosed:        410,
	ErrRevoked:       410,
	ErrRateLimited:   429,
	ErrBusy:          503,
	ErrServerError:   500,
}

// Error is the error of device enrollment. Its text holds only the code.
type Error struct {
	Code ErrorCode
	// RetryAfter is the server's Retry-After for rate_limited and busy, or 0.
	RetryAfter time.Duration
}

func (e *Error) Error() string { return "device enrollment: " + string(e.Code) }

// StatusFor returns the HTTP status of a wire code, or 0 for a code that is
// not sent on the wire.
func StatusFor(code ErrorCode) int { return wireStatus[code] }

// Size limits of the HTTP bodies.
const (
	// maxRequestBody bounds the enroll request body.
	maxRequestBody = 1024
	// maxHelloBody bounds a hello answer and an error body.
	maxHelloBody = 256
	// maxSealedLength bounds the sealed registration in characters.
	maxSealedLength = 1024
	// maxSuccessBody bounds a success body: a sealed registration and the
	// other members.
	maxSuccessBody = maxSealedLength + 64
)

var errMalformed = errors.New("device enrollment: malformed message")

// Request is the body of the enroll POST.
type Request struct {
	DK    []byte // the device's X25519 public key: 32 bytes, canonical
	Model string // "" or one of Models
	Proof string // 43 characters
}

type requestJSON struct {
	V     int    `json:"v"`
	DK    string `json:"dk"`
	M     string `json:"m,omitempty"`
	Proof string `json:"proof"`
}

// EncodeRequest validates req and returns its body.
func EncodeRequest(req Request) ([]byte, error) {
	if !validDeviceKey(req.DK) || !validModel(req.Model) {
		return nil, errMalformed
	}
	if _, ok := decodeMAC(req.Proof); !ok {
		return nil, errMalformed
	}
	return json.Marshal(requestJSON{V: 1, DK: base64.StdEncoding.EncodeToString(req.DK), M: req.Model, Proof: req.Proof})
}

// DecodeRequest reads and validates an enroll request body: ASCII, at most
// 1024 bytes, one JSON object with exactly the keys v (1), dk, proof and
// optionally m, without unknown or duplicate keys.
func DecodeRequest(r io.Reader) (Request, error) {
	data, err := readLimited(r, maxRequestBody)
	defer clear(data)
	if err != nil {
		return Request{}, err
	}
	o, err := parseObject(data, []string{"v", "dk", "proof"}, []string{"m"})
	defer o.clear()
	if err != nil {
		return Request{}, err
	}
	var req Request
	dk, ok := o.str("dk")
	if !ok {
		return Request{}, errMalformed
	}
	if req.DK, ok = decodeDeviceKey(dk); !ok {
		return Request{}, errMalformed
	}
	if req.Proof, ok = o.str("proof"); !ok {
		return Request{}, errMalformed
	}
	if _, ok := decodeMAC(req.Proof); !ok {
		return Request{}, errMalformed
	}
	if _, present := o["m"]; present {
		if req.Model, ok = o.str("m"); !ok || req.Model == "" || !validModel(req.Model) {
			return Request{}, errMalformed
		}
	}
	return req, nil
}

// HelloAnswer is the body of a hello answer: status 200 with the relay's
// hello, or with Revoked status 410 for a code revoked since the relay
// started.
type HelloAnswer struct {
	Hello   string // 43 characters
	Revoked bool
}

type helloJSON struct {
	V     int    `json:"v"`
	Error string `json:"error,omitempty"`
	Hello string `json:"hello"`
}

// EncodeHello returns the body of a hello answer: {"v":1,"hello":…} or
// {"v":1,"error":"revoked","hello":…}.
func EncodeHello(a HelloAnswer) ([]byte, error) {
	if _, ok := decodeMAC(a.Hello); !ok {
		return nil, errMalformed
	}
	body := helloJSON{V: 1, Hello: a.Hello}
	if a.Revoked {
		body.Error = string(ErrRevoked)
	}
	return json.Marshal(body)
}

// DecodeHello reads a hello answer of at most 256 bytes with exactly the keys
// v and hello, plus error "revoked" for a revoked code.
func DecodeHello(r io.Reader) (HelloAnswer, error) {
	data, err := readLimited(r, maxHelloBody)
	if err != nil {
		return HelloAnswer{}, err
	}
	o, err := parseObject(data, []string{"v", "hello"}, []string{"error"})
	if err != nil {
		return HelloAnswer{}, err
	}
	var a HelloAnswer
	var ok bool
	if a.Hello, ok = o.str("hello"); !ok {
		return HelloAnswer{}, errMalformed
	}
	if _, ok := decodeMAC(a.Hello); !ok {
		return HelloAnswer{}, errMalformed
	}
	if _, present := o["error"]; present {
		if code, ok := o.str("error"); !ok || ErrorCode(code) != ErrRevoked {
			return HelloAnswer{}, errMalformed
		}
		a.Revoked = true
	}
	return a, nil
}

// Success is the body of a successful enroll answer: status 201 for a new
// device, 200 for one already registered.
type Success struct {
	New    bool
	Sealed string // unpadded base64url, at most 1024 characters
}

type successJSON struct {
	V      int    `json:"v"`
	New    bool   `json:"new"`
	Sealed string `json:"sealed"`
}

// EncodeSuccess returns the body {"v":1,"new":…,"sealed":…}.
func EncodeSuccess(s Success) ([]byte, error) {
	if !validSealed(s.Sealed) {
		return nil, errMalformed
	}
	return json.Marshal(successJSON{V: 1, New: s.New, Sealed: s.Sealed})
}

// DecodeSuccess reads a success body with exactly the keys v, new and sealed.
func DecodeSuccess(r io.Reader) (Success, error) {
	data, err := readLimited(r, maxSuccessBody)
	if err != nil {
		return Success{}, err
	}
	o, err := parseObject(data, []string{"v", "new", "sealed"}, nil)
	if err != nil {
		return Success{}, err
	}
	var s Success
	var ok bool
	if s.New, ok = o.boolean("new"); !ok {
		return Success{}, errMalformed
	}
	if s.Sealed, ok = o.str("sealed"); !ok || !validSealed(s.Sealed) {
		return Success{}, errMalformed
	}
	return s, nil
}

type errorJSON struct {
	V     int    `json:"v"`
	Error string `json:"error"`
}

// EncodeError returns the error body {"v":1,"error":…} of a wire code.
func EncodeError(code ErrorCode) ([]byte, error) {
	if StatusFor(code) == 0 {
		return nil, errMalformed
	}
	return json.Marshal(errorJSON{V: 1, Error: string(code)})
}

// DecodeError reads an error body of at most 256 bytes with exactly the keys
// v and error, whose value is a wire code.
func DecodeError(r io.Reader) (ErrorCode, error) {
	data, err := readLimited(r, maxHelloBody)
	if err != nil {
		return "", err
	}
	o, err := parseObject(data, []string{"v", "error"}, nil)
	if err != nil {
		return "", err
	}
	code, ok := o.str("error")
	if !ok || StatusFor(ErrorCode(code)) == 0 {
		return "", errMalformed
	}
	return ErrorCode(code), nil
}

// validSealed reports whether sealed is unpadded base64url of at most 1024
// characters that holds at least a nonce and a tag.
func validSealed(sealed string) bool {
	if len(sealed) > maxSealedLength {
		return false
	}
	decoded, ok := decodeBase64URL(sealed)
	return ok && len(decoded) > nonceSize+tagSize
}

// validDeviceKey reports whether dk is a canonical X25519 public key that is
// not zero.
func validDeviceKey(dk []byte) bool {
	return CanonicalPublicKey(dk) && cuvenpayload.ValidKey(base64.StdEncoding.EncodeToString(dk))
}

// decodeDeviceKey decodes a device key in padded standard base64.
func decodeDeviceKey(value string) ([]byte, bool) {
	if !cuvenpayload.ValidKey(value) {
		return nil, false
	}
	dk, err := base64.StdEncoding.DecodeString(value)
	if err != nil || !CanonicalPublicKey(dk) {
		return nil, false
	}
	return dk, true
}

// readLimited reads all of r, at most limit bytes.
func readLimited(r io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(data) > limit {
		clear(data)
		return nil, errMalformed
	}
	return data, nil
}

// object holds the members of one strictly parsed JSON object, not yet
// interpreted.
type object map[string]json.RawMessage

// clear overwrites every value, since some of them are keys.
func (o object) clear() {
	for _, raw := range o {
		clear(raw)
	}
}

// parseObject parses data as one ASCII JSON object whose keys are exactly
// the required keys and some of the optional ones, without duplicates and
// with nothing after it. "v" must be the integer 1. It clears what it parsed
// when it fails.
func parseObject(data []byte, required, optional []string) (object, error) {
	for _, c := range data {
		if c >= 0x80 {
			return nil, errMalformed
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errMalformed
	}
	o := make(object, len(required)+len(optional))
	fail := func() (object, error) {
		o.clear()
		return nil, errMalformed
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fail()
		}
		key, ok := token.(string)
		if !ok {
			return fail()
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return fail()
		}
		if _, duplicate := o[key]; duplicate || (!slices.Contains(required, key) && !slices.Contains(optional, key)) {
			clear(raw)
			return fail()
		}
		o[key] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return fail()
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fail()
	}
	for _, key := range required {
		if _, present := o[key]; !present {
			return fail()
		}
	}
	if raw, present := o["v"]; present && string(raw) != "1" {
		return fail()
	}
	return o, nil
}

// str returns a member that is a JSON string.
func (o object) str(key string) (string, bool) {
	raw := o[key]
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

// boolean returns a member that is a JSON boolean.
func (o object) boolean(key string) (bool, bool) {
	switch string(o[key]) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// strs returns a member that is a JSON array of strings.
func (o object) strs(key string) ([]string, bool) {
	raw := o[key]
	var elements []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &elements) != nil {
		return nil, false
	}
	values := make([]string, 0, len(elements))
	for _, element := range elements {
		value, ok := object{"": element}.str("")
		if !ok {
			return nil, false
		}
		values = append(values, value)
	}
	return values, true
}
