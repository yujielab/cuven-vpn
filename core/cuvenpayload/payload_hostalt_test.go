package cuvenpayload

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// payloadJSON returns the decoded JSON body of a CUVEN1 text.
func payloadJSON(t testing.TB, text string) string {
	t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, Prefix))
	if err != nil {
		t.Fatalf("decode text: %v", err)
	}
	return string(data)
}

// TestHostAlternatesRoundTrip checks that "ha" survives Encode/Decode for both kinds and encodes right after "h".
// "ha" is a later, optional addition, like "r": a code without it is byte-identical to a pre-"ha" code (the golden
// vectors, unchanged, prove this), and a pre-"ha" app rejects a code that carries it as an unknown key.
func TestHostAlternatesRoundTrip(t *testing.T) {
	_, golden, _ := readGolden(t)

	// Two alternates, distinct from the v6 golden host and one another (a second v4 relay plus one more).
	p := golden
	p.HostAlternates = []string{"198.51.100.7", "198.51.100.8"}
	text, err := Encode(p)
	if err != nil {
		t.Fatalf("Encode with ha: %v", err)
	}
	if dec := payloadJSON(t, text); !strings.Contains(dec, `"ha":[`) || strings.Index(dec, `"ha":`) < strings.Index(dec, `"h":`) {
		t.Fatalf("ha is not encoded after h: %s", dec)
	}
	got, err := Decode(text)
	if err != nil {
		t.Fatalf("Decode with ha: %v", err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatalf("round trip changed the payload:\n got %#v\nwant %#v", got, p)
	}

	// One alternate on the enroll kind.
	_, egolden, _ := readEnrollGolden(t)
	ep := egolden
	ep.HostAlternates = []string{"198.51.100.9"}
	etext, err := EncodeEnroll(ep)
	if err != nil {
		t.Fatalf("EncodeEnroll with ha: %v", err)
	}
	egot, err := DecodeEnroll(etext)
	if err != nil {
		t.Fatalf("DecodeEnroll with ha: %v", err)
	}
	if !reflect.DeepEqual(egot, ep) {
		t.Fatalf("enroll round trip changed the payload:\n got %#v\nwant %#v", egot, ep)
	}

	// A code without ha still decodes (and the golden tests prove it is byte-identical to before).
	if _, err := Encode(golden); err != nil {
		t.Fatalf("Encode without ha: %v", err)
	}
}

// TestHostAlternatesEncodeRejections checks the values Encode refuses, all reported against "ha".
func TestHostAlternatesEncodeRejections(t *testing.T) {
	_, golden, _ := readGolden(t)
	cases := []struct {
		name string
		ha   []string
	}{
		{"three", []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"}},
		{"duplicate", []string{"198.51.100.7", "198.51.100.7"}},
		{"equal-to-host", []string{golden.Host}},
		{"hostname", []string{"relay.example.com"}},
		{"zone", []string{"fe80::1%eth0"}},
		{"brackets", []string{"[2001:db8::2]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := golden
			p.HostAlternates = c.ha
			_, err := Encode(p)
			var fe *FieldError
			if err == nil || !errors.As(err, &fe) || fe.Key != "ha" {
				t.Fatalf("want FieldError ha, got %v", err)
			}
		})
	}
}

// TestHostAlternatesDecodeRejections checks malformed "ha" the decoder must refuse (built by hand, since Encode
// would not emit them).
func TestHostAlternatesDecodeRejections(t *testing.T) {
	_, _, compact := readGolden(t)
	base := objectFields(t, compact)
	cases := []struct {
		name, raw, wantKey string
	}{
		{"present-empty", `[]`, "ha"},
		{"not-array", `"198.51.100.7"`, "ha"},
		{"element-not-string", `[7]`, "ha"},
		{"duplicate", `["198.51.100.7","198.51.100.7"]`, "ha"},
		{"non-numeric", `["relay.example.com"]`, "ha"},
		{"three", `["198.51.100.7","198.51.100.8","198.51.100.9"]`, "ha"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := wrap(object(append(base, field{"ha", c.raw})))
			_, err := Decode(text)
			var fe *FieldError
			if err == nil || !errors.As(err, &fe) || fe.Key != c.wantKey {
				t.Fatalf("want FieldError %q, got %v", c.wantKey, err)
			}
		})
	}
}
