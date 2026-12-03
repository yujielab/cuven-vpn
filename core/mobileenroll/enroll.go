// Package mobileenroll is the gomobile API the Cuven Solomon app uses to register this device
// with a multi-device code. It is bound into its own framework and linked only into the app.
package mobileenroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll/enrollclient"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/internal/quiet"
)

// maxRequest bounds the request JSON.
const maxRequest = 4096

// enroll runs the registration; tests replace it.
var enroll = enrollclient.Enroll

// Enroller runs one registration. Enroll blocks; Cancel may be called from any thread.
type Enroller struct {
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
}

// NewEnroller returns an Enroller.
func NewEnroller() *Enroller {
	quiet.Silence()
	e := &Enroller{}
	e.init()
	return e
}

// init makes a zero Enroller, as gomobile's default constructor creates it,
// usable too.
func (e *Enroller) init() {
	e.once.Do(func() { e.ctx, e.cancel = context.WithCancel(context.Background()) })
}

// Enroll takes the JSON request and returns the JSON result. It returns an error only for a
// request that fails validation; server and network failures are {"ok":false,…}.
//
// The request is a JSON object with exactly the keys v (1), host (a numeric
// IP address), port, codeRelayKey, devicePublicKey, proofKey and sealKey
// (padded standard base64 of 32 bytes), and optionally sni, pin (64 lowercase
// hex digits; sni or pin is required) and model. The result is
// {"v":1,"ok":true,"new":…,"name":…,"addresses":[…],"presharedKey":…,"relayKey":…}
// or {"v":1,"ok":false,"error":…,"retryAfter":<whole seconds>}.
func (e *Enroller) Enroll(request string) (string, error) {
	quiet.Silence()
	e.init()
	params, err := parseRequest([]byte(request))
	defer clearParams(&params)
	if err != nil {
		return "", err
	}
	if e.ctx.Err() != nil {
		return encodeFailure(&cuvenenroll.Error{Code: cuvenenroll.ErrCancelled})
	}
	result, err := enroll(e.ctx, params)
	if err != nil {
		return encodeFailure(err)
	}
	return encodeSuccess(result)
}

// Cancel ends a running Enroll, which then returns the error "cancelled", and
// makes every later Enroll return it at once.
func (e *Enroller) Cancel() {
	quiet.Silence()
	e.init()
	e.cancel()
}

// requestError reports an invalid request. Its text names at most the key.
type requestError struct{ key string }

func (e *requestError) Error() string {
	if e.key == "" {
		return "mobileenroll: invalid request"
	}
	return "mobileenroll: invalid request: " + e.key
}

func invalid(key string) error { return &requestError{key: key} }

// parseRequest parses and validates the request strictly.
func parseRequest(data []byte) (enrollclient.Params, error) {
	var p enrollclient.Params
	fields, err := parseObject(data,
		[]string{"v", "host", "port", "codeRelayKey", "devicePublicKey", "proofKey", "sealKey"},
		[]string{"sni", "pin", "model"})
	defer clearFields(fields)
	if err != nil {
		return p, err
	}
	if string(fields["v"]) != "1" {
		return p, invalid("v")
	}
	host, ok := stringField(fields, "host")
	if !ok {
		return p, invalid("host")
	}
	if p.Host, err = netip.ParseAddr(host); err != nil || p.Host.Zone() != "" {
		return p, invalid("host")
	}
	port, ok := portField(fields["port"])
	if !ok {
		return p, invalid("port")
	}
	p.Port = port
	if _, present := fields["sni"]; present {
		if p.ServerName, ok = stringField(fields, "sni"); !ok || !cuvenpayload.ValidServerName(p.ServerName) {
			return p, invalid("sni")
		}
	}
	if _, present := fields["pin"]; present {
		pin, ok := stringField(fields, "pin")
		if !ok || len(pin) != 64 || !isLowerHex(pin) {
			return p, invalid("pin")
		}
		p.Pin, _ = hex.DecodeString(pin)
	}
	if p.ServerName == "" && p.Pin == nil {
		return p, invalid("sni")
	}
	for _, key := range []struct {
		name string
		dst  *[]byte
	}{
		{"codeRelayKey", &p.CodeRelayKey},
		{"devicePublicKey", &p.DevicePublicKey},
		{"proofKey", &p.ProofKey},
		{"sealKey", &p.SealKey},
	} {
		value, ok := stringField(fields, key.name)
		if !ok || !cuvenpayload.ValidKey(value) {
			return p, invalid(key.name)
		}
		*key.dst, _ = base64.StdEncoding.DecodeString(value)
	}
	if !cuvenenroll.CanonicalPublicKey(p.DevicePublicKey) {
		return p, invalid("devicePublicKey")
	}
	if _, present := fields["model"]; present {
		if p.Model, ok = stringField(fields, "model"); !ok || !slices.Contains(cuvenenroll.Models, p.Model) {
			return p, invalid("model")
		}
	}
	p.Transport = enrollclient.TransportAuto
	return p, nil
}

func clearParams(p *enrollclient.Params) {
	clear(p.CodeRelayKey)
	clear(p.ProofKey)
	clear(p.SealKey)
}

type successJSON struct {
	V            int      `json:"v"`
	OK           bool     `json:"ok"`
	New          bool     `json:"new"`
	Name         string   `json:"name"`
	Addresses    []string `json:"addresses"`
	PresharedKey string   `json:"presharedKey"`
	RelayKey     string   `json:"relayKey"`
}

type failureJSON struct {
	V          int    `json:"v"`
	OK         bool   `json:"ok"`
	Error      string `json:"error"`
	RetryAfter int64  `json:"retryAfter"`
}

func encodeSuccess(result enrollclient.Result) (string, error) {
	r := result.Registration
	defer clear(r.PresharedKey)
	defer clear(r.RelayKey)
	out := successJSON{
		V: 1, OK: true, New: result.New, Name: r.Name, Addresses: make([]string, len(r.Addresses)),
		PresharedKey: base64.StdEncoding.EncodeToString(r.PresharedKey), RelayKey: base64.StdEncoding.EncodeToString(r.RelayKey),
	}
	for i, address := range r.Addresses {
		out.Addresses[i] = address.String()
	}
	data, err := json.Marshal(out)
	defer clear(data)
	if err != nil {
		return encodeFailure(&cuvenenroll.Error{Code: cuvenenroll.ErrProtocol})
	}
	return string(data), nil
}

// encodeFailure returns the result of an error from the client. retryAfter
// is the server's Retry-After in whole seconds for rate_limited and busy, and
// 0 otherwise.
func encodeFailure(err error) (string, error) {
	var enrollErr *cuvenenroll.Error
	code, retryAfter := cuvenenroll.ErrProtocol, time.Duration(0)
	if errors.As(err, &enrollErr) && enrollErr.Code != "" {
		code = enrollErr.Code
		if code == cuvenenroll.ErrRateLimited || code == cuvenenroll.ErrBusy {
			retryAfter = max(0, enrollErr.RetryAfter)
		}
	}
	seconds := int64((retryAfter + time.Second - 1) / time.Second)
	data, _ := json.Marshal(failureJSON{V: 1, OK: false, Error: string(code), RetryAfter: seconds})
	return string(data), nil
}

// parseObject parses data as one ASCII JSON object whose keys are exactly
// the required keys and some of the optional ones, without duplicates and
// with nothing after it.
func parseObject(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	if len(data) > maxRequest {
		return nil, invalid("")
	}
	for _, c := range data {
		if c >= 0x80 {
			return nil, invalid("")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid("")
	}
	fields := make(map[string]json.RawMessage, len(required)+len(optional))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			clearFields(fields)
			return nil, invalid("")
		}
		key, _ := token.(string)
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			clearFields(fields)
			return nil, invalid("")
		}
		if _, duplicate := fields[key]; duplicate || (!slices.Contains(required, key) && !slices.Contains(optional, key)) {
			// The key is not echoed.
			clear(raw)
			clearFields(fields)
			return nil, invalid("")
		}
		fields[key] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		clearFields(fields)
		return nil, invalid("")
	}
	if _, err := decoder.Token(); err != io.EOF {
		clearFields(fields)
		return nil, invalid("")
	}
	for _, key := range required {
		if _, present := fields[key]; !present {
			clearFields(fields)
			return nil, invalid(key)
		}
	}
	return fields, nil
}

func clearFields(fields map[string]json.RawMessage) {
	for _, raw := range fields {
		clear(raw)
	}
}

// stringField returns a member that is a JSON string.
func stringField(fields map[string]json.RawMessage, key string) (string, bool) {
	raw := fields[key]
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

// portField accepts a plain decimal integer literal from 1 to 65535.
func portField(raw json.RawMessage) (uint16, bool) {
	if len(raw) == 0 || len(raw) > 5 || raw[0] == '0' {
		return 0, false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	port, err := strconv.ParseUint(string(raw), 10, 16)
	return uint16(port), err == nil && port > 0
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
