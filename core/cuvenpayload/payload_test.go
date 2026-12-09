package cuvenpayload

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var update = flag.Bool("update", false,
	"rewrite testdata/invalid.txt from invalidVectors and testdata/enroll-invalid.txt from invalidEnrollVectors")

// readGolden returns the payload line of testdata/golden.txt and the fields
// of testdata/golden.json. The Swift tests embed the same line.
func readGolden(t testing.TB) (string, Payload, []byte) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	line, ok := strings.CutSuffix(string(text), "\n")
	if !ok || strings.ContainsAny(line, "\r\n") {
		t.Fatal("golden.txt must hold exactly one line")
	}
	fields, err := os.ReadFile(filepath.Join("testdata", "golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want Payload
	decoder := json.NewDecoder(bytes.NewReader(fields))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&want); err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, fields); err != nil {
		t.Fatal(err)
	}
	return line, want, compact.Bytes()
}

func TestGoldenVector(t *testing.T) {
	line, want, compact := readGolden(t)
	got, err := Decode(line)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded fields differ from golden.json:\n got %#v\nwant %#v", got, want)
	}
	encoded, err := Encode(want)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != line {
		t.Fatalf("Encode does not reproduce golden.txt:\n got %s\nwant %s", encoded, line)
	}
	// The encoder writes the keys of golden.json in their order, without
	// white space.
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, compact) {
		t.Fatalf("payload JSON differs from compact golden.json:\n got %s\nwant %s", data, compact)
	}
	// Every field, optional ones included, is exercised by the vector, but
	// "r" (payload_rome_test.go): the vector is a code from before it.
	value := reflect.ValueOf(want)
	for i := range value.NumField() {
		if value.Type().Field(i).Name != "RomeLink" && value.Type().Field(i).Name != "HostAlternates" && value.Field(i).IsZero() {
			t.Fatalf("golden vector leaves %s empty", value.Type().Field(i).Name)
		}
	}
}

func TestMinimalRoundTrip(t *testing.T) {
	_, golden, _ := readGolden(t)
	minimal := Payload{
		Version: 1, Type: "wg", Host: "2001:db8::10", Port: 8443,
		CertificatePin: golden.CertificatePin,
		PrivateKey:     golden.PrivateKey, PeerPublicKey: golden.PeerPublicKey, RelayKey: golden.RelayKey,
		Addresses: []string{"fd66:66::2/128"},
	}
	text, err := Encode(minimal)
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"n"`, `"sni"`, `"psk"`, " ", "\n"} {
		if bytes.Contains(data, []byte(absent)) {
			t.Fatalf("encoding contains %q: %s", absent, data)
		}
	}
	got, err := Decode(text)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, minimal) {
		t.Fatalf("round trip changed the payload:\n got %#v\nwant %#v", got, minimal)
	}
	// A CA certificate without a pin is the other accepted form.
	minimal.CertificatePin = ""
	minimal.ServerName = "relay.example.com"
	if _, err := Encode(minimal); err != nil {
		t.Fatal(err)
	}
}

type invalidVector struct {
	label string
	text  string
	// reason is a substring the error must contain.
	reason string
}

// field is one key of the golden object with its JSON value.
type field struct{ key, raw string }

func goldenFields(t testing.TB) []field {
	t.Helper()
	_, golden, compact := readGolden(t)
	var fields []field
	decoder := json.NewDecoder(bytes.NewReader(compact))
	if _, err := decoder.Token(); err != nil {
		t.Fatal(err)
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, field{key.(string), string(raw)})
	}
	if len(fields) != reflect.ValueOf(golden).NumField()-2 {
		t.Fatal("golden.json does not hold every key but r and ha")
	}
	return fields
}

func object(fields []field) string {
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = fmt.Sprintf("%q:%s", f.key, f.raw)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func replaced(fields []field, key, raw string) []field {
	out := make([]field, 0, len(fields))
	found := false
	for _, f := range fields {
		if f.key == key {
			f.raw = raw
			found = true
		}
		out = append(out, f)
	}
	if !found {
		panic("no field " + key)
	}
	return out
}

func without(fields []field, keys ...string) []field {
	var out []field
	for _, f := range fields {
		if !strings.Contains(" "+strings.Join(keys, " ")+" ", " "+f.key+" ") {
			out = append(out, f)
		}
	}
	return out
}

func wrap(json string) string { return Prefix + base64.RawURLEncoding.EncodeToString([]byte(json)) }

func quoted(s string) string { return fmt.Sprintf("%q", s) }

func keyOf(data []byte) string { return quoted(base64.StdEncoding.EncodeToString(data)) }

// invalidVectors builds the negative vectors in testdata/invalid.txt. Each
// one differs from the golden vector in a single respect.
func invalidVectors(t testing.TB) []invalidVector {
	t.Helper()
	line, _, compact := readGolden(t)
	base := goldenFields(t)
	body := strings.TrimPrefix(line, Prefix)
	value := func(key string) string {
		for _, f := range base {
			if f.key == key {
				return strings.Trim(f.raw, `"`)
			}
		}
		panic("no field " + key)
	}
	pin, privateKey := value("pin"), value("k")
	// A length of 1 modulo 4 is never valid base64.
	truncated := len(body) - 1
	for truncated%4 != 1 {
		truncated--
	}
	mutated := func(label, key, raw string) invalidVector {
		return invalidVector{label, wrap(object(replaced(base, key, raw))), quoted(key)}
	}
	missing := func(key string) invalidVector {
		return invalidVector{key + "-missing", wrap(object(without(base, key))), quoted(key) + " is required"}
	}
	vectors := []invalidVector{
		{"prefix-missing", body, "does not start with"},
		{"prefix-lowercase", "cuven1:" + body, "does not start with"},
		{"prefix-version-2", "CUVEN2:" + body, "does not start with"},
		{"prefix-without-colon", "CUVEN1" + body, "does not start with"},
		{"prefix-only", Prefix, "no content"},
		{"leading-space", " " + line, "does not start with"},
		{"trailing-space", line + " ", "base64url"},
		{"base64-space-inside", Prefix + body[:40] + " " + body[40:], "base64url"},
		{"base64-invalid-character", Prefix + body[:40] + "*" + body[41:], "base64url"},
		// The standard alphabet's "+" and "/" stand for base64url's "-" and "_".
		{"base64-standard-alphabet", Prefix + body[:40] + "+" + body[41:60] + "/" + body[61:], "base64url"},
		{"base64-truncated", Prefix + body[:truncated], "base64url"},
		{"too-long", Prefix + strings.Repeat("A", MaxLength-len(Prefix)+1), "longer than"},
		{"utf8-invalid", wrap(object(replaced(base, "n", "\"home\xffrelay\""))), "UTF-8"},
		{"json-truncated", wrap(string(compact[:len(compact)-1])), "JSON"},
		{"json-trailing-object", wrap(string(compact) + "{}"), "after the JSON object"},
		{"json-trailing-garbage", wrap(string(compact) + "x"), "after the JSON object"},
		{"json-array", wrap("[" + string(compact) + "]"), "not a JSON object"},
		{"json-string", wrap(`"CUVEN"`), "not a JSON object"},
		{"json-null", wrap("null"), "not a JSON object"},
		{"json-byte-order-mark", wrap("\ufeff" + string(compact)), "not a JSON object"},
		{"key-duplicate-v", wrap(object(append([]field{{"v", "1"}}, base...))), `"v" appears more than once`},
		{"key-duplicate-k", wrap(object(append(base, field{"k", quoted(privateKey)}))), `"k" appears more than once`},
		{"key-unknown", wrap(object(append(base, field{"x", "1"}))), "unknown key"},
		{"key-uppercase", wrap(object(append([]field{{"V", "1"}}, without(base, "v")...))), "unknown key"},
		{"key-insecure", wrap(object(append(base, field{"insecure", "true"}))), "unknown key"},
		missing("v"), missing("t"), missing("h"), missing("p"),
		missing("k"), missing("pk"), missing("rk"), missing("a"),
		{"sni-and-pin-missing", wrap(object(without(base, "sni", "pin"))), `"sni" or "pin" is required`},
		mutated("v-string", "v", `"1"`),
		mutated("v-float", "v", "1.0"),
		mutated("v-exponent", "v", "1e0"),
		mutated("v-negative", "v", "-1"),
		mutated("v-true", "v", "true"),
		mutated("v-0", "v", "0"),
		mutated("v-2", "v", "2"),
		mutated("t-hy2", "t", `"hy2"`),
		mutated("t-uppercase", "t", `"WG"`),
		mutated("t-number", "t", "1"),
		mutated("n-empty", "n", `""`),
		mutated("n-too-long", "n", quoted(strings.Repeat("n", 33))),
		mutated("n-space", "n", `"home relay"`),
		mutated("n-slash", "n", `"home/relay"`),
		mutated("n-non-ascii", "n", `"家"`),
		mutated("n-null", "n", "null"),
		mutated("h-hostname", "h", `"relay.example.com"`),
		mutated("h-bracketed", "h", `"[2001:db8::10]"`),
		mutated("h-zone", "h", `"fe80::1%en0"`),
		mutated("h-with-port", "h", `"203.0.113.10:443"`),
		mutated("h-leading-zero", "h", `"203.0.113.010"`),
		mutated("h-empty", "h", `""`),
		mutated("h-number", "h", "3405803786"),
		mutated("p-0", "p", "0"),
		mutated("p-65536", "p", "65536"),
		mutated("p-string", "p", `"443"`),
		mutated("p-float", "p", "443.0"),
		mutated("p-negative", "p", "-443"),
		mutated("p-null", "p", "null"),
		mutated("sni-uppercase", "sni", `"Relay.Example.com"`),
		mutated("sni-trailing-dot", "sni", `"relay.example.com."`),
		mutated("sni-ipv4", "sni", `"203.0.113.10"`),
		mutated("sni-numeric", "sni", `"1.2.3"`),
		mutated("sni-ipv6", "sni", `"2001:db8::10"`),
		mutated("sni-empty", "sni", `""`),
		mutated("sni-empty-label", "sni", `"relay..example.com"`),
		mutated("sni-underscore", "sni", `"re_lay.example.com"`),
		mutated("sni-leading-hyphen", "sni", `"-relay.example.com"`),
		mutated("sni-label-too-long", "sni", quoted(strings.Repeat("a", 64)+".example.com")),
		mutated("sni-too-long", "sni", quoted(strings.Repeat("a.", 126)+"com")),
		mutated("sni-null", "sni", "null"),
		mutated("pin-uppercase", "pin", quoted(strings.ToUpper(pin))),
		mutated("pin-short", "pin", quoted(pin[:63])),
		mutated("pin-long", "pin", quoted(pin+"0")),
		mutated("pin-non-hex", "pin", quoted("g"+pin[1:])),
		mutated("pin-colons", "pin", quoted(pin[:2]+":"+pin[2:])),
		mutated("pin-null", "pin", "null"),
		mutated("k-zero", "k", keyOf(make([]byte, 32))),
		mutated("k-short", "k", keyOf(bytes.Repeat([]byte{7}, 31))),
		mutated("k-long", "k", keyOf(bytes.Repeat([]byte{7}, 33))),
		mutated("k-unpadded", "k", quoted(strings.TrimRight(privateKey, "="))),
		mutated("k-url-alphabet", "k", quoted(base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb, 0xff}, 16)))),
		// The last character carries bits that a canonical encoder leaves zero.
		mutated("k-noncanonical", "k", quoted(noncanonical(t, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), stdAlphabet))),
		mutated("k-whitespace", "k", quoted(" "+privateKey)),
		mutated("k-number", "k", "1"),
		mutated("pk-zero", "pk", keyOf(make([]byte, 32))),
		mutated("pk-short", "pk", keyOf(bytes.Repeat([]byte{7}, 16))),
		mutated("psk-zero", "psk", keyOf(make([]byte, 32))),
		mutated("psk-empty", "psk", `""`),
		mutated("psk-null", "psk", "null"),
		mutated("rk-zero", "rk", keyOf(make([]byte, 32))),
		mutated("rk-short", "rk", keyOf(bytes.Repeat([]byte{7}, 31))),
		mutated("rk-hex", "rk", quoted(strings.Repeat("ab", 32))),
		mutated("a-empty", "a", "[]"),
		mutated("a-three", "a", `["10.66.66.2/32","fd66:66::2/128","10.66.67.2/32"]`),
		mutated("a-two-ipv4", "a", `["10.66.66.2/32","10.66.67.2/32"]`),
		mutated("a-two-ipv6", "a", `["fd66:66::2/128","fd66:67::2/128"]`),
		mutated("a-no-prefix", "a", `["10.66.66.2"]`),
		mutated("a-prefix-0", "a", `["10.66.66.2/0"]`),
		mutated("a-prefix-33", "a", `["10.66.66.2/33"]`),
		mutated("a-ipv6-prefix-129", "a", `["fd66:66::2/129"]`),
		mutated("a-prefix-leading-zero", "a", `["10.66.66.2/032"]`),
		mutated("a-hostname", "a", `["relay.example.com/32"]`),
		mutated("a-zone", "a", `["fe80::2%en0/64"]`),
		mutated("a-string", "a", `"10.66.66.2/32"`),
		mutated("a-number-element", "a", `[1]`),
		mutated("a-null-element", "a", `[null]`),
		mutated("a-null", "a", "null"),
	}
	// Padding needs an object whose length is not a multiple of three; the
	// name is varied until it is.
	for i := 0; ; i++ {
		json := object(replaced(base, "n", quoted(fmt.Sprintf("relay-%d", i))))
		if padded := base64.URLEncoding.EncodeToString([]byte(json)); strings.HasSuffix(padded, "=") {
			vectors = append(vectors,
				invalidVector{"base64-padding", Prefix + padded, "base64url"},
				// Strict decoding refuses nonzero bits after the last byte.
				invalidVector{"base64-noncanonical", Prefix + noncanonical(t, padded, urlAlphabet), "base64url"},
			)
			break
		}
	}
	return vectors
}

const (
	stdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// noncanonical sets an unused low bit in the last character of a padded
// encoding and keeps the padding only for the standard alphabet.
func noncanonical(t testing.TB, padded, alphabet string) string {
	t.Helper()
	raw := strings.TrimRight(padded, "=")
	last := strings.IndexByte(alphabet, raw[len(raw)-1])
	if last < 0 || last&1 != 0 || raw == padded {
		t.Fatal("unexpected base64 encoding")
	}
	altered := raw[:len(raw)-1] + string(alphabet[last|1])
	encoding := base64.RawURLEncoding
	if alphabet == stdAlphabet {
		altered += padded[len(raw):]
		encoding = base64.StdEncoding
	}
	if decoded, err := encoding.DecodeString(altered); err != nil || encoding.EncodeToString(decoded) != padded[:len(encoding.EncodeToString(decoded))] {
		t.Fatal("altered encoding is not a lenient alias of the original")
	}
	return altered
}

func formatVectors(vectors []invalidVector) []byte {
	var out bytes.Buffer
	out.WriteString("# Negative vectors for cuvenpayload.Decode, generated by\n")
	out.WriteString("# go test ./cuvenpayload -run TestInvalidVectors -update\n")
	out.WriteString("# Each line is a label, a tab and a payload text that must be rejected.\n")
	out.WriteString("# Each differs from golden.txt in one respect; see invalidVectors in payload_test.go.\n")
	for _, v := range vectors {
		out.WriteString(v.label + "\t" + v.text + "\n")
	}
	return out.Bytes()
}

func TestInvalidVectors(t *testing.T) {
	vectors := invalidVectors(t)
	path := filepath.Join("testdata", "invalid.txt")
	want := formatVectors(vectors)
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("testdata/invalid.txt is out of date; run go test ./cuvenpayload -run TestInvalidVectors -update")
	}
	_, golden, _ := readGolden(t)
	secrets := []string{golden.PrivateKey, golden.PresharedKey, golden.RelayKey}
	labels := map[string]bool{}
	for _, v := range vectors {
		if labels[v.label] || strings.ContainsAny(v.label, " \t") {
			t.Fatalf("label %q is repeated or has white space", v.label)
		}
		labels[v.label] = true
		if strings.ContainsAny(v.text, "\t\r\n") {
			t.Fatalf("%s: vector text cannot be stored on one line", v.label)
		}
		p, err := Decode(v.text)
		if err == nil {
			t.Errorf("%s: accepted %#v", v.label, p)
			continue
		}
		var fieldErr *FieldError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &fieldErr) || !strings.Contains(err.Error(), v.reason) {
			t.Errorf("%s: error %q does not mention %q", v.label, err, v.reason)
		}
		if !reflect.DeepEqual(p, Payload{}) {
			t.Errorf("%s: returned fields with an error", v.label)
		}
		for _, secret := range secrets {
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), secret[:16]) {
				t.Errorf("%s: error exposes a key: %v", v.label, err)
			}
		}
	}
}

func TestLineBreaksRejected(t *testing.T) {
	line, _, _ := readGolden(t)
	body := strings.TrimPrefix(line, Prefix)
	for _, text := range []string{
		line + "\n", line + "\r\n", "\n" + line, Prefix + body[:60] + "\n" + body[60:], Prefix + body[:60] + "\r" + body[60:],
	} {
		if _, err := Decode(text); err == nil {
			t.Fatalf("accepted a payload with a line break: %q", text)
		}
	}
}

func TestEncodeValidates(t *testing.T) {
	_, golden, _ := readGolden(t)
	for name, mutate := range map[string]func(*Payload){
		"version 0":           func(p *Payload) { p.Version = 0 },
		"type":                func(p *Payload) { p.Type = "hy2" },
		"name":                func(p *Payload) { p.Name = "home relay" },
		"host name":           func(p *Payload) { p.Host = "relay.example.com" },
		"port":                func(p *Payload) { p.Port = 70000 },
		"server name":         func(p *Payload) { p.ServerName = "Relay.example.com" },
		"pin":                 func(p *Payload) { p.CertificatePin = strings.ToUpper(p.CertificatePin) },
		"neither sni nor pin": func(p *Payload) { p.ServerName, p.CertificatePin = "", "" },
		"private key":         func(p *Payload) { p.PrivateKey = p.PrivateKey[:43] },
		"public key":          func(p *Payload) { p.PeerPublicKey = "" },
		"preshared key":       func(p *Payload) { p.PresharedKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		"relay key":           func(p *Payload) { p.RelayKey = p.PrivateKey + "AAAA" },
		"no address":          func(p *Payload) { p.Addresses = nil },
		"same family":         func(p *Payload) { p.Addresses = []string{"10.0.0.2/32", "10.0.0.3/32"} },
	} {
		p := golden
		p.Addresses = append([]string(nil), golden.Addresses...)
		mutate(&p)
		text, err := Encode(p)
		if err == nil {
			t.Fatalf("%s: encoded an invalid payload %q", name, text)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: error %v does not wrap ErrInvalid", name, err)
		}
		for _, secret := range []string{golden.PrivateKey, golden.PresharedKey, golden.RelayKey} {
			if strings.Contains(err.Error(), secret[:16]) {
				t.Fatalf("%s: error exposes a key: %v", name, err)
			}
		}
	}
}

func TestFormattingRedactsSecrets(t *testing.T) {
	_, golden, _ := readGolden(t)
	for _, text := range []string{
		fmt.Sprint(golden), fmt.Sprintf("%v %+v %#v %s", golden, golden, golden, golden), fmt.Sprintf("%v", &golden),
	} {
		for _, secret := range []string{golden.PrivateKey, golden.PresharedKey, golden.RelayKey} {
			if strings.Contains(text, secret) {
				t.Fatalf("formatting exposes a key: %s", text)
			}
		}
		if !strings.Contains(text, golden.Host) || !strings.Contains(text, golden.PeerPublicKey) {
			t.Fatalf("formatting hides public fields: %s", text)
		}
	}
}

func TestValidServerName(t *testing.T) {
	for _, name := range []string{"relay.example.com", "a", "xn--bcher-kva.example", "a-b.c-d", "1.example", "example.123a"} {
		if !ValidServerName(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{
		"", "Relay.example.com", "relay.example.com.", ".example.com", "a..b", "-a.b", "a-.b", "a_b.c", "1.2.3.4",
		"10", "1.2.3", "::1", "[::1]", "relay.example.com:443", "relay example.com", strings.Repeat("a", 64) + ".b",
		strings.Repeat("a.", 126) + "bc", "bücher.example",
	} {
		if ValidServerName(name) {
			t.Errorf("accepted %q", name)
		}
	}
	if long := strings.Repeat("a.", 125) + "abc"; len(long) != 253 || !ValidServerName(long) {
		t.Errorf("rejected a %d-character name", len(long))
	}
}

func TestValidKey(t *testing.T) {
	_, golden, _ := readGolden(t)
	if !ValidKey(golden.PrivateKey) {
		t.Fatal("rejected a wg genkey style key")
	}
	for _, key := range []string{
		"", strings.TrimRight(golden.PrivateKey, "="), golden.PrivateKey + "\n", " " + golden.PrivateKey[1:],
		base64.StdEncoding.EncodeToString(make([]byte, 32)), base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)),
	} {
		if ValidKey(key) {
			t.Errorf("accepted %q", key)
		}
	}
}

// FuzzDecode checks that whatever Decode accepts is valid and that its
// canonical encoding decodes to the same payload.
func FuzzDecode(f *testing.F) {
	line, _, _ := readGolden(f)
	f.Add(line)
	for _, v := range invalidVectors(f) {
		f.Add(v.text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		p, err := Decode(text)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v does not wrap ErrInvalid", err)
			}
			return
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("decoded an invalid payload: %v", err)
		}
		encoded, err := Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Decode(encoded)
		if err != nil || !reflect.DeepEqual(again, p) {
			t.Fatalf("re-encoding changed the payload: %v", err)
		}
	})
}

// readEnrollGolden returns the payload line of testdata/enroll-golden.txt and
// the fields of testdata/enroll-golden.json, which is compact. The Swift tests
// read the same files.
func readEnrollGolden(t testing.TB) (string, EnrollPayload, []byte) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "enroll-golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	line, ok := strings.CutSuffix(string(text), "\n")
	if !ok || strings.ContainsAny(line, "\r\n") {
		t.Fatal("enroll-golden.txt must hold exactly one line")
	}
	fields, err := os.ReadFile(filepath.Join("testdata", "enroll-golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	compact, ok := bytes.CutSuffix(fields, []byte("\n"))
	if !ok || bytes.ContainsAny(compact, "\r\n") {
		t.Fatal("enroll-golden.json must hold exactly one line")
	}
	var want EnrollPayload
	decoder := json.NewDecoder(bytes.NewReader(compact))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&want); err != nil {
		t.Fatal(err)
	}
	return line, want, compact
}

// objectFields splits a compact JSON object into its members.
func objectFields(t testing.TB, compact []byte) []field {
	t.Helper()
	var fields []field
	decoder := json.NewDecoder(bytes.NewReader(compact))
	if _, err := decoder.Token(); err != nil {
		t.Fatal(err)
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, field{key.(string), string(raw)})
	}
	return fields
}

func TestEnrollGoldenVector(t *testing.T) {
	line, want, compact := readEnrollGolden(t)
	if len(line) != 354 {
		t.Fatalf("enroll golden text has %d characters, want 354", len(line))
	}
	got, err := DecodeEnroll(line)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded fields differ from enroll-golden.json:\n got %#v\nwant %#v", got, want)
	}
	encoded, err := EncodeEnroll(want)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != line {
		t.Fatalf("EncodeEnroll does not reproduce enroll-golden.txt:\n got %s\nwant %s", encoded, line)
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, compact) {
		t.Fatalf("payload JSON differs from enroll-golden.json:\n got %s\nwant %s", data, compact)
	}
	// The golden vector is a code without Rome ("r" is optional and has its
	// own tests in payload_rome_test.go): every other field is set.
	value := reflect.ValueOf(want)
	for i := range value.NumField() {
		if value.Type().Field(i).Name != "RomeLink" && value.Type().Field(i).Name != "HostAlternates" && value.Field(i).IsZero() {
			t.Fatalf("enroll golden vector leaves %s empty", value.Type().Field(i).Name)
		}
	}
	if fields := objectFields(t, compact); len(fields) != value.NumField()-2 {
		t.Fatal("enroll-golden.json does not hold every key but r and ha")
	}
}

func TestEnrollMinimalRoundTrip(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	minimal := EnrollPayload{
		Version: 1, Type: TypeEnroll, Host: "2001:db8::10", Port: 8443, ServerName: "relay.example.com",
		CodeSecret: golden.CodeSecret, PeerPublicKey: golden.PeerPublicKey,
	}
	text, err := EncodeEnroll(minimal)
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, Prefix))
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"n"`, `"pin"`, " ", "\n"} {
		if bytes.Contains(data, []byte(absent)) {
			t.Fatalf("encoding contains %q: %s", absent, data)
		}
	}
	got, err := DecodeEnroll(text)
	if err != nil || !reflect.DeepEqual(got, minimal) {
		t.Fatalf("round trip changed the payload: %v\n got %#v\nwant %#v", err, got, minimal)
	}
}

// invalidEnrollVectors builds the negative vectors in
// testdata/enroll-invalid.txt. Each one differs from the enroll golden vector
// in a single respect.
func invalidEnrollVectors(t testing.TB) []invalidVector {
	t.Helper()
	_, golden, compact := readEnrollGolden(t)
	base := objectFields(t, compact)
	label := func(name string) string { return "enroll-" + name }
	mutated := func(name, key, raw string) invalidVector {
		return invalidVector{label(name), wrap(object(replaced(base, key, raw))), quoted(key)}
	}
	missing := func(key string) invalidVector {
		return invalidVector{label(key + "-missing"), wrap(object(without(base, key))), quoted(key) + " is required"}
	}
	added := func(name, key, raw string) invalidVector {
		return invalidVector{label(name), wrap(object(append(append([]field(nil), base...), field{key, raw}))), quoted(key) + " is not allowed"}
	}
	// Insignificant white space makes the text too long and changes nothing
	// else.
	var tooLong string
	for pad := 0; len(tooLong) <= MaxLength; pad++ {
		tooLong = wrap("{" + strings.Repeat(" ", pad) + string(compact[1:]))
	}
	_, wireGuard, _ := readGolden(t)
	return []invalidVector{
		missing("v"), missing("t"), missing("k"), missing("pk"), missing("h"), missing("p"),
		{label("sni-and-pin-missing"), wrap(object(without(base, "sni", "pin"))), `"sni" or "pin" is required`},
		added("with-rk", "rk", quoted(wireGuard.RelayKey)),
		added("with-psk", "psk", quoted(wireGuard.PresharedKey)),
		added("with-a", "a", `["10.66.66.2/32"]`),
		{label("unknown-key"), wrap(object(append(append([]field(nil), base...), field{"x", "1"}))), "unknown key"},
		{label("duplicate-k"), wrap(object(append(append([]field(nil), base...), field{"k", quoted(golden.CodeSecret)}))), `"k" appears more than once`},
		mutated("k-short", "k", keyOf(bytes.Repeat([]byte{7}, 31))),
		mutated("k-zero", "k", keyOf(make([]byte, 32))),
		mutated("k-unpadded", "k", quoted(strings.TrimRight(golden.CodeSecret, "="))),
		mutated("k-urlsafe-alphabet", "k", quoted(base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb, 0xff}, 16)))),
		mutated("k-noncanonical", "k", quoted(noncanonical(t, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), stdAlphabet))),
		mutated("pk-zero", "pk", keyOf(make([]byte, 32))),
		mutated("t-uppercase", "t", `"ENROLL"`),
		mutated("v-2", "v", "2"),
		mutated("n-empty", "n", `""`),
		mutated("n-too-long", "n", quoted(strings.Repeat("n", 33))),
		mutated("h-hostname", "h", `"relay.example.com"`),
		mutated("pin-uppercase", "pin", quoted(strings.ToUpper(golden.CertificatePin))),
		mutated("sni-uppercase", "sni", `"Relay.Example.com"`),
		mutated("p-0", "p", "0"),
		{label("too-long"), tooLong, "longer than"},
		{"wg-golden-as-enroll", wrap(object(replaced(goldenFields(t), "t", quoted(TypeEnroll)))), "is not allowed"},
	}
}

func formatEnrollVectors(vectors []invalidVector) []byte {
	var out bytes.Buffer
	out.WriteString("# Negative vectors for cuvenpayload.DecodeEnroll, generated by\n")
	out.WriteString("# go test ./cuvenpayload -run TestInvalidEnrollVectors -update\n")
	out.WriteString("# Each line is a label, a tab and a payload text that must be rejected.\n")
	out.WriteString("# Each differs from enroll-golden.txt in one respect; see invalidEnrollVectors in payload_test.go.\n")
	for _, v := range vectors {
		out.WriteString(v.label + "\t" + v.text + "\n")
	}
	return out.Bytes()
}

func TestInvalidEnrollVectors(t *testing.T) {
	vectors := invalidEnrollVectors(t)
	path := filepath.Join("testdata", "enroll-invalid.txt")
	want := formatEnrollVectors(vectors)
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("testdata/enroll-invalid.txt is out of date; run go test ./cuvenpayload -run TestInvalidEnrollVectors -update")
	}
	_, golden, _ := readEnrollGolden(t)
	labels := map[string]bool{}
	for _, v := range vectors {
		if labels[v.label] || strings.ContainsAny(v.label, " \t") {
			t.Fatalf("label %q is repeated or has white space", v.label)
		}
		labels[v.label] = true
		if strings.ContainsAny(v.text, "\t\r\n") {
			t.Fatalf("%s: vector text cannot be stored on one line", v.label)
		}
		p, err := DecodeEnroll(v.text)
		if err == nil {
			t.Errorf("%s: accepted %#v", v.label, p)
			continue
		}
		var fieldErr *FieldError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &fieldErr) || !strings.Contains(err.Error(), v.reason) {
			t.Errorf("%s: error %q does not mention %q", v.label, err, v.reason)
		}
		if !reflect.DeepEqual(p, EnrollPayload{}) {
			t.Errorf("%s: returned fields with an error", v.label)
		}
		if strings.Contains(err.Error(), golden.CodeSecret[:16]) {
			t.Errorf("%s: error exposes the code secret: %v", v.label, err)
		}
		if decoded, err := DecodeAny(v.text); err == nil {
			t.Errorf("%s: DecodeAny accepted %#v", v.label, decoded)
		}
	}
}

// readVectorFile returns the texts of a vector file by label.
func readVectorFile(t *testing.T, name string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		label, text, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		if !ok {
			t.Fatalf("%s: malformed line %q", name, line)
		}
		texts[label] = text
	}
	return texts
}

func TestDecodeKinds(t *testing.T) {
	wgLine, wgGolden, _ := readGolden(t)
	enrollLine, enrollGolden, _ := readEnrollGolden(t)
	var fieldErr *FieldError
	if p, err := Decode(enrollLine); !errors.As(err, &fieldErr) || fieldErr.Key != "t" || !reflect.DeepEqual(p, Payload{}) {
		t.Fatalf("Decode of an enroll code: %v", err)
	}
	if p, err := DecodeEnroll(wgLine); !errors.As(err, &fieldErr) || fieldErr.Key != "t" || !reflect.DeepEqual(p, EnrollPayload{}) {
		t.Fatalf("DecodeEnroll of a wg code: %v", err)
	}
	if got, err := DecodeAny(wgLine); err != nil || !reflect.DeepEqual(got, wgGolden) {
		t.Fatalf("DecodeAny of a wg code: %#v, %v", got, err)
	}
	if got, err := DecodeAny(enrollLine); err != nil || !reflect.DeepEqual(got, enrollGolden) {
		t.Fatalf("DecodeAny of an enroll code: %#v, %v", got, err)
	}
	// "v" and "t" are checked before the key set, so an old decoder that
	// knows every enroll key reaches its kind check.
	for _, other := range []string{"hy2", "WG"} {
		text := wrap(object(replaced(objectFields(t, []byte(object(goldenFields(t)))), "t", quoted(other))))
		if _, err := DecodeAny(text); !errors.As(err, &fieldErr) || fieldErr.Key != "t" {
			t.Fatalf("kind %q: %v", other, err)
		}
	}
	for label, text := range readVectorFile(t, "invalid.txt") {
		if decoded, err := DecodeAny(text); err == nil {
			t.Errorf("invalid.txt %s: DecodeAny accepted %#v", label, decoded)
		}
	}
	if texts := readVectorFile(t, "enroll-invalid.txt"); len(texts) != len(invalidEnrollVectors(t)) {
		t.Fatalf("enroll-invalid.txt holds %d vectors", len(texts))
	}
}

// The largest code a server writes (IPv6, pin, a 32-character name, port
// 65535) must stay a QR code that phones read easily.
func TestEnrollSizeBudget(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	largest := golden
	largest.Name = strings.Repeat("a", 32)
	largest.Host = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
	largest.Port = 65535
	largest.ServerName = ""
	text, err := EncodeEnroll(largest)
	if err != nil {
		t.Fatal(err)
	}
	if len(text) > 400 {
		t.Fatalf("the largest enroll code has %d characters, more than 400", len(text))
	}
}

func TestEncodeEnrollValidates(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	for name, mutate := range map[string]func(*EnrollPayload){
		"version 0":           func(p *EnrollPayload) { p.Version = 0 },
		"wg type":             func(p *EnrollPayload) { p.Type = TypeWireGuard },
		"name":                func(p *EnrollPayload) { p.Name = "home relay" },
		"host name":           func(p *EnrollPayload) { p.Host = "relay.example.com" },
		"port":                func(p *EnrollPayload) { p.Port = 0 },
		"server name":         func(p *EnrollPayload) { p.ServerName = "Relay.example.com" },
		"pin":                 func(p *EnrollPayload) { p.CertificatePin = p.CertificatePin[:63] },
		"neither sni nor pin": func(p *EnrollPayload) { p.ServerName, p.CertificatePin = "", "" },
		"code secret":         func(p *EnrollPayload) { p.CodeSecret = p.CodeSecret[:43] },
		"zero code secret":    func(p *EnrollPayload) { p.CodeSecret = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		"public key":          func(p *EnrollPayload) { p.PeerPublicKey = "" },
	} {
		p := golden
		mutate(&p)
		text, err := EncodeEnroll(p)
		if err == nil {
			t.Fatalf("%s: encoded an invalid payload %q", name, text)
		}
		if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), golden.CodeSecret[:16]) {
			t.Fatalf("%s: error %v", name, err)
		}
	}
}

func TestEnrollFormattingRedactsSecret(t *testing.T) {
	_, golden, _ := readEnrollGolden(t)
	for _, text := range []string{
		fmt.Sprint(golden), fmt.Sprintf("%v %+v %#v %s", golden, golden, golden, golden), fmt.Sprintf("%v", &golden),
	} {
		if strings.Contains(text, golden.CodeSecret) || strings.Contains(text, golden.CodeSecret[:16]) {
			t.Fatalf("formatting exposes the code secret: %s", text)
		}
		if !strings.Contains(text, golden.Host) || !strings.Contains(text, golden.PeerPublicKey) {
			t.Fatalf("formatting hides public fields: %s", text)
		}
	}
}

// FuzzDecodeAny checks that whatever DecodeAny accepts is valid and that its
// canonical encoding decodes to the same value.
func FuzzDecodeAny(f *testing.F) {
	line, _, _ := readEnrollGolden(f)
	f.Add(line)
	for _, v := range invalidEnrollVectors(f) {
		f.Add(v.text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		decoded, err := DecodeAny(text)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v does not wrap ErrInvalid", err)
			}
			return
		}
		var encoded string
		switch p := decoded.(type) {
		case Payload:
			encoded, err = Encode(p)
		case EnrollPayload:
			encoded, err = EncodeEnroll(p)
		default:
			t.Fatalf("decoded %T", decoded)
		}
		if err != nil {
			t.Fatal(err)
		}
		again, err := DecodeAny(encoded)
		if err != nil || !reflect.DeepEqual(again, decoded) {
			t.Fatalf("re-encoding changed the payload: %v", err)
		}
	})
}
