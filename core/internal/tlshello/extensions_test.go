package tlshello

import (
	"bytes"
	"testing"
)

func TestParseHello(t *testing.T) {
	msg := hello("relay.test")
	if r, h := ParseHello(msg[:10]); r != More || h != nil {
		t.Fatalf("prefix: %v", r)
	}
	r, h := ParseHello(append(msg, 0xff))
	if r != Done {
		t.Fatalf("result %v", r)
	}
	if h.Version != 0x0303 || len(h.Random) != 32 || len(h.CipherSuites) != 1 || h.CipherSuites[0] != 0x1301 {
		t.Fatalf("fields %+v", h)
	}
	sni := h.Extension(0)
	if sni == nil || !bytes.Contains(sni.Data, []byte("relay.test")) || h.Extension(51) != nil {
		t.Fatalf("extensions %+v", h.Extensions)
	}
	// Every truncation of the body's declared length is invalid.
	for n := 4; n < len(msg); n++ {
		bad := append([]byte{}, msg[:n]...)
		size := n - 4
		bad[1], bad[2], bad[3] = byte(size>>16), byte(size>>8), byte(size)
		if r, _ := ParseHello(bad); r != Invalid && n != 4+2+32+1+4+2 {
			t.Fatalf("truncated to %d: %v", n, r)
		}
	}
}

func TestLists(t *testing.T) {
	if l, ok := U16List([]byte{0, 4, 0x11, 0xec, 0, 0x1d}); !ok || len(l) != 2 || l[0] != 0x11ec || l[1] != 0x1d {
		t.Fatalf("list %v %v", l, ok)
	}
	if _, ok := U16List([]byte{0, 3, 1, 2, 3}); ok {
		t.Fatal("odd list accepted")
	}
	g, ok := KeyShareGroups([]byte{0, 9, 0x0a, 0x0a, 0, 1, 0, 0, 0x1d, 0, 0})
	if !ok || len(g) != 2 || g[0] != 0x0a0a || g[1] != 0x1d {
		t.Fatalf("groups %v %v", g, ok)
	}
	if _, ok := KeyShareGroups([]byte{0, 4, 0, 0x1d, 0, 9}); ok {
		t.Fatal("short share accepted")
	}
}

func FuzzParseHello(f *testing.F) {
	f.Add(hello("relay.test"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, h := ParseHello(data)
		if (r == Done) != (h != nil) {
			t.Fatalf("result %v with hello %v", r, h != nil)
		}
		if r == Done {
			// The SNI parser agrees on what is a ClientHello.
			if r2, _ := ParseHandshake(data); r2 == More {
				t.Fatal("ParseHandshake wants more")
			}
			for _, e := range h.Extensions {
				U16List(e.Data)
				KeyShareGroups(e.Data)
			}
		}
	})
}

// hello builds a minimal ClientHello handshake message: one suite, no
// compression, a server_name extension.
func hello(name string) []byte {
	sni := []byte{0, byte(len(name) + 3), 0, 0, byte(len(name))}
	sni = append(sni, name...)
	ext := append([]byte{0, 0, 0, byte(len(sni))}, sni...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0, 0, byte(len(ext)))
	body = append(body, ext...)
	return append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}
