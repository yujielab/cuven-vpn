//go:build advlab

package fingerprint

import (
	"bytes"
	"testing"
)

// minimalHello builds a ClientHello handshake message: one suite, no
// compression, a server_name extension.
func minimalHello(name string) []byte {
	sni := []byte{0, byte(len(name) + 3), 0, 0, byte(len(name))}
	sni = append(sni, name...)
	ext := append([]byte{0, 0, 0, byte(len(sni))}, sni...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	return append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestParseHello(t *testing.T) {
	msg := minimalHello(CaptureName)
	if r, _, _ := parseHello(msg[:10]); r != helloMore {
		t.Fatalf("prefix: %v", r)
	}
	r, h, size := parseHello(append(msg, 0xff))
	if r != helloDone || size != len(msg) {
		t.Fatalf("result %v, size %d of %d", r, size, len(msg))
	}
	if h.Version != 0x0303 || len(h.CipherSuites) != 1 || h.CipherSuites[0] != 0x1301 {
		t.Fatalf("fields %+v", h)
	}
	if e := h.Extension(0); e == nil || !bytes.Contains(e.Data, []byte(CaptureName)) || h.Extension(51) != nil {
		t.Fatalf("extensions %+v", h.Extensions)
	}
	// A body cut short of its declared extensions is invalid.
	bad := append([]byte{}, msg[:len(msg)-3]...)
	size = len(bad) - 4
	bad[1], bad[2], bad[3] = byte(size>>16), byte(size>>8), byte(size)
	if r, _, _ := parseHello(bad); r != helloInvalid {
		t.Fatalf("truncated extensions: %v", r)
	}
	if l, ok := u16List([]byte{0, 4, 0x11, 0xec, 0, 0x1d}); !ok || len(l) != 2 || l[1] != 0x1d {
		t.Fatalf("list %v %v", l, ok)
	}
	if g, ok := keyShareGroups([]byte{0, 9, 0x0a, 0x0a, 0, 1, 0, 0, 0x1d, 0, 0}); !ok || len(g) != 2 || g[1] != 0x1d {
		t.Fatalf("groups %v %v", g, ok)
	}
}

// Every captured flight's Raw is the whole ClientHello: 4 + its declared
// length (it once lost 4 bytes to operator precedence).
func TestFlightRawIsTheWholeHello(t *testing.T) {
	for i, f := range loadChromium(t) {
		want := 4 + (int(f.Raw[1])<<16 | int(f.Raw[2])<<8 | int(f.Raw[3]))
		if len(f.Raw) != want {
			t.Fatalf("flight %d: Raw %d bytes, the message is %d", i, len(f.Raw), want)
		}
	}
}
