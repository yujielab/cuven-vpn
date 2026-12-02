// Package mobilespeed is the gomobile API the Cuven Solomon app uses to
// measure the segment from the phone through the tunnel to the user's own
// relay (SPEC11 §5), with package speedtest. It is bound into CuvenEnroll,
// the app's framework; the tunnel extension does not link it.
//
// The test contacts only the user's own relay, on its HTTPS ports, with the
// relay's certificate pin. In the app process, while the VPN is up, its
// connections follow the tunnel. Results live in memory only, and nothing is
// logged.
package mobilespeed

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/internal/quiet"
	"github.com/yujielab/cuven-vpn/core/speedtest"
)

// maxParams bounds the params JSON.
const maxParams = 4096

// RelaySpeedTest runs one relay speed test at a time. Its methods may be
// called from any thread; none of them blocks on the network.
type RelaySpeedTest struct {
	once sync.Once
	test *speedtest.Test
}

// NewRelaySpeedTest returns a RelaySpeedTest that has not started.
func NewRelaySpeedTest() *RelaySpeedTest {
	quiet.Silence()
	t := &RelaySpeedTest{}
	t.init()
	return t
}

// init makes a zero RelaySpeedTest, as gomobile's default constructor
// creates it, usable too.
func (t *RelaySpeedTest) init() {
	t.once.Do(func() { t.test = speedtest.New() })
}

// Start checks the params JSON and starts a test in the background. It
// returns an error, which names at most the offending key, for invalid
// params or while a test runs; network failures show in Snapshot.
//
// The params are a JSON object with exactly the keys v (1), endpoint (the
// relay's "host:port", the host a numeric IP address or a DNS name),
// relayKey (padded standard base64 of 32 bytes) and carrier ("https3" or
// "tcp"), and optionally sni (the TLS server name), pin (64 lowercase hex
// digits: the SHA-256 of the relay's leaf certificate) and limited (true on
// an expensive or constrained path: Low Data Mode lowers the data caps to
// 50 MB down and 25 MB up). The relay key is used for this test only and
// cleared when it ends.
func (t *RelaySpeedTest) Start(paramsJSON string) error {
	quiet.Silence()
	t.init()
	params, err := parseParams([]byte(paramsJSON))
	defer clear(params.RelayKey)
	if err != nil {
		return err
	}
	if err := t.test.Start(params); err != nil {
		if errors.Is(err, speedtest.ErrRunning) {
			return errRunning
		}
		return invalid("")
	}
	return nil
}

// Snapshot returns the current state as JSON, in the shapes of SPEC10 §2:
//
//	{"phase":"idle|latency|download|upload|finished|stopped|failed",
//	 "progress":0…1, "latencyMs":n|null, "jitterMs":n|null,
//	 "download":{"samples":[{"time":s,"mbps":n}],"reading":n|null,"p90":n|null,
//	             "loadedLatencyMs":n|null,"loadedJitterMs":n|null,"plannedDuration":10},
//	 "upload":{…the same…},
//	 "bytesUsed":n, "limitedByDataMode":bool, "carrier":"https3|tcp",
//	 "error":"unsupported|unreachable|pin|tls|busy|budget|protocol", "retryAfter":s}
//
// error and retryAfter are present only for "failed" (retryAfter only for
// "budget"). "unsupported" means the relay does not offer the speed test:
// it is older, or holds another key.
func (t *RelaySpeedTest) Snapshot() string {
	quiet.Silence()
	t.init()
	data, err := json.Marshal(t.test.Snapshot())
	if err != nil {
		return `{"phase":"failed","error":"protocol"}`
	}
	return string(data)
}

// Stop ends a running test at once: its state becomes "stopped" with every
// result so far, and its connections are closed in the background. It does
// nothing when no test runs.
func (t *RelaySpeedTest) Stop() {
	quiet.Silence()
	t.init()
	t.test.Stop()
}

// paramsError reports invalid params. Its text names at most the key, never
// a value.
type paramsError struct{ key string }

func (e *paramsError) Error() string {
	if e.key == "" {
		return "mobilespeed: invalid params"
	}
	return "mobilespeed: invalid params: " + e.key
}

func invalid(key string) error { return &paramsError{key: key} }

var errRunning = errors.New("mobilespeed: a test is running")

// parseParams parses and checks the params strictly.
func parseParams(data []byte) (speedtest.Params, error) {
	var p speedtest.Params
	fields, err := parseObject(data, []string{"v", "endpoint", "relayKey", "carrier"}, []string{"sni", "pin", "limited"})
	defer clearFields(fields)
	if err != nil {
		return p, err
	}
	if string(fields["v"]) != "1" {
		return p, invalid("v")
	}
	var ok bool
	if p.Endpoint, ok = stringField(fields, "endpoint"); !ok || !speedtest.ValidEndpoint(p.Endpoint) {
		return p, invalid("endpoint")
	}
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
	key, ok := stringField(fields, "relayKey")
	if !ok || !cuvenpayload.ValidKey(key) {
		return p, invalid("relayKey")
	}
	p.RelayKey, _ = base64.StdEncoding.DecodeString(key)
	carrier, _ := stringField(fields, "carrier")
	switch p.Carrier = speedtest.Carrier(carrier); p.Carrier {
	case speedtest.CarrierHTTPS3, speedtest.CarrierTCP:
	default:
		return p, invalid("carrier")
	}
	if raw, present := fields["limited"]; present {
		switch string(raw) {
		case "true":
			p.Limited = true
		case "false":
		default:
			return p, invalid("limited")
		}
	}
	return p, nil
}

// parseObject parses data as one ASCII JSON object whose keys are exactly
// the required keys and some of the optional ones, without duplicates and
// with nothing after it.
func parseObject(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	if len(data) > maxParams {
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

func isLowerHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
