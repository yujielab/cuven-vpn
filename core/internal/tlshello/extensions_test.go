package tlshello

import (
	"bytes"
	"testing"
)

func TestParseClientHelloRealClient(t *testing.T) {
	data := clientHello(t, "fields.example")
	h, ok := ParseClientHello(data[5:])
	if !ok || h.LegacyVersion != 0x0303 || len(h.Random) != 32 || len(h.CipherSuites) == 0 {
		t.Fatalf("%v %+v", ok, h)
	}
	sni, ok := h.Extension(ExtServerName)
	if !ok || !bytes.HasSuffix(sni, []byte("fields.example")) {
		t.Fatal("server_name")
	}
	if _, ok := h.Extension(ExtSupportedVersions); !ok {
		t.Fatal("supported_versions")
	}
	n := 0
	for range U16s(h.CipherSuites) {
		n++
	}
	if n != len(h.CipherSuites)/2 {
		t.Fatal("cipher suites")
	}
	var order []uint16
	for typ := range h.Each {
		order = append(order, typ)
	}
	if len(order) < 5 {
		t.Fatalf("extensions %v", order)
	}
}

func TestParseClientHelloRefuses(t *testing.T) {
	good := helloWith(sniExt("x.example"))
	for name, b := range map[string][]byte{
		"truncated":      good[:len(good)-1],
		"not a hello":    append([]byte{2}, good[1:]...),
		"odd suites":     helloOddSuites(),
		"trailing bytes": trailing(good),
	} {
		if _, ok := ParseClientHello(b); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := ParseClientHello(good); !ok {
		t.Fatal("good hello refused")
	}
}

// trailing returns the hello with one byte after its extension block (the message length grown to cover it).
func trailing(hello []byte) []byte {
	b := append(bytes.Clone(hello), 0)
	size := messageSize(b) + 1
	b[1], b[2], b[3] = byte(size>>16), byte(size>>8), byte(size)
	return b
}

func helloOddSuites() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 3, 0x13, 0x01, 0x00, 1, 0)
	return append([]byte{1, 0, 0, byte(len(body))}, body...)
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(helloWith(sniExt("fuzz.example"), ext(extECH, []byte{1, 2})))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, ok := ParseClientHello(b)
		if !ok {
			return
		}
		for typ, data := range h.Each {
			_, _ = typ, data
		}
		if r, _ := ParseHandshake(b); r == Invalid && len(h.Extensions) == 0 {
			// ParseHandshake reads a hello without extensions as valid too
			t.Fatal("disagree")
		}
	})
}
