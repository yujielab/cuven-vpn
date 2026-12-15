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

// TestNoAlternatesInCodes pins security review M6: no code carries an alternate relay address. Neither kind has a
// field that encodes as "ha", so no encoder (cuvenctl, -client-payload, the enrolment admin) can write one, and a
// code issued while "ha" existed still decodes, its addresses dropped, and re-encodes without them.
func TestNoAlternatesInCodes(t *testing.T) {
	for _, v := range []any{Payload{}, EnrollPayload{}} {
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); name == legacyAlternatesKey {
				t.Fatalf("%s.%s encodes as %q", typ.Name(), typ.Field(i).Name, name)
			}
		}
	}
	_, golden, compact := readGolden(t)
	old := wrap(object(append(objectFields(t, compact), field{legacyAlternatesKey, `["198.51.100.7","198.51.100.8"]`})))
	p, err := Decode(old)
	if err != nil {
		t.Fatalf("a code with %q no longer decodes: %v", legacyAlternatesKey, err)
	}
	if !reflect.DeepEqual(p, golden) {
		t.Fatalf("decoded %v, want the golden payload with the alternates dropped", p)
	}
	text, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if body := payloadJSON(t, text); strings.Contains(body, `"ha"`) || strings.Contains(body, "198.51.100.7") {
		t.Fatalf("re-encoded code carries the alternates: %s", body)
	}
}

// TestLegacyAlternatesDecodeRejections: a malformed legacy "ha" still fails as before (the code is malformed), even
// though its addresses are never used.
func TestLegacyAlternatesDecodeRejections(t *testing.T) {
	_, _, compact := readGolden(t)
	base := objectFields(t, compact)
	for name, raw := range map[string]string{
		"present-empty": `[]`, "not-array": `"198.51.100.7"`, "element-not-string": `[7]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(wrap(object(append(base, field{legacyAlternatesKey, raw}))))
			var fe *FieldError
			if err == nil || !errors.As(err, &fe) || fe.Key != legacyAlternatesKey {
				t.Fatalf("want FieldError %q, got %v", legacyAlternatesKey, err)
			}
		})
	}
}
