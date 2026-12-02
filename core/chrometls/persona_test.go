package chrometls

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// helloShape is a ClientHello's observable structure with the per-handshake
// random parts normalized: GREASE values, key share data, the GREASE-ECH
// payload and the extension order.
type helloShape struct {
	suites     []uint16
	extensions map[uint16][]byte // GREASE types merged under 0x0a0a
	echLength  int
	greaseExts int
	order      []uint16
}

func shapeOf(t *testing.T, ext map[uint16][]byte, count map[uint16]int, order []uint16, suites []uint16) helloShape {
	t.Helper()
	s := helloShape{extensions: map[uint16][]byte{}}
	for _, v := range suites {
		if isGrease(v) {
			v = 0x0a0a
		}
		s.suites = append(s.suites, v)
	}
	for kind, data := range ext {
		switch {
		case isGrease(kind):
			s.greaseExts += count[kind]
			continue
		case kind == 51: // key_share: groups only
			data = keyShareGroups(data)
		case kind == 0xfe0d: // GREASE ECH: random content, its length is checked
			s.echLength = len(data)
			data = nil
		case kind == 10 || kind == 43: // supported_groups, supported_versions: GREASE normalized
			data = slices.Clone(data)
			for i := len(data) % 2; i+1 < len(data); i += 2 {
				if isGrease(binary.BigEndian.Uint16(data[i:])) {
					data[i], data[i+1] = 0x0a, 0x0a
				}
			}
		}
		s.extensions[kind] = data
	}
	s.order = order
	return s
}

func keyShareGroups(data []byte) []byte {
	var out []byte
	data = data[2:]
	for len(data) >= 4 {
		g := binary.BigEndian.Uint16(data)
		if isGrease(g) {
			g = 0x0a0a
		}
		out = binary.BigEndian.AppendUint16(out, g)
		n := int(binary.BigEndian.Uint16(data[2:]))
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		if isGrease(g) {
			out = out[:len(out)-2]
		}
		data = data[4+n:]
	}
	return out
}

// rawHello captures one ClientHello written by handshake.
func rawHello(t *testing.T, handshake func(net.Conn)) helloShape {
	t.Helper()
	var order []uint16
	var suites []uint16
	ext, count := captureHelloWith(t, handshake, func(hello []byte) {
		h := hello[2+32:]
		h = h[1+int(h[0]):]
		n := int(binary.BigEndian.Uint16(h))
		for i := 0; i < n; i += 2 {
			suites = append(suites, binary.BigEndian.Uint16(h[2+i:]))
		}
		h = h[2+n:]
		h = h[1+int(h[0]):]
		e := h[2 : 2+binary.BigEndian.Uint16(h)]
		for len(e) >= 4 {
			order = append(order, binary.BigEndian.Uint16(e))
			e = e[4+binary.BigEndian.Uint16(e[2:]):]
		}
	})
	return shapeOf(t, ext, count, order, suites)
}

// TestBuiltinPersonaKeepsTodaysHello checks that the built-in persona sends
// what the TCP carrier sent before personas: uTLS's HelloChrome_133 with
// renegotiation_info as RenegotiateNever (the same bytes) and the PSK slot.
func TestBuiltinPersonaKeepsTodaysHello(t *testing.T) {
	positions := map[uint16]map[int]bool{}
	oursECH, chromeECH := map[int]bool{}, map[int]bool{}
	for range 40 {
		ours := rawHello(t, func(conn net.Conn) { Client(t.Context(), conn, Options{ServerName: "relay.test"}) })
		chrome := rawHello(t, func(conn net.Conn) {
			utls.UClient(conn, &utls.Config{ServerName: "relay.test"}, utls.HelloChrome_133).HandshakeContext(t.Context())
		})
		if !slices.Equal(ours.suites, chrome.suites) {
			t.Fatalf("cipher suites %x, HelloChrome_133 %x", ours.suites, chrome.suites)
		}
		if ours.greaseExts != 2 || chrome.greaseExts != 2 {
			t.Fatalf("GREASE extensions: ours %d, Chrome %d", ours.greaseExts, chrome.greaseExts)
		}
		if len(ours.extensions) != len(chrome.extensions) {
			t.Fatalf("%d extension types, HelloChrome_133 %d", len(ours.extensions), len(chrome.extensions))
		}
		for kind, data := range chrome.extensions {
			got, ok := ours.extensions[kind]
			if !ok || !bytes.Equal(got, data) {
				t.Fatalf("extension %#x: %x, HelloChrome_133 %x", kind, got, data)
			}
		}
		oursECH[ours.echLength] = true
		chromeECH[chrome.echLength] = true
		// GREASE first and last, everything else shuffled.
		if !isGrease(ours.order[0]) || !isGrease(ours.order[len(ours.order)-1]) {
			t.Fatalf("GREASE not at both ends: %x", ours.order)
		}
		for i, kind := range ours.order {
			if positions[kind] == nil {
				positions[kind] = map[int]bool{}
			}
			positions[kind][i] = true
		}
	}
	for l := range oursECH {
		if !chromeECH[l] && len(chromeECH) == 4 {
			t.Fatalf("GREASE ECH extension of %d bytes; HelloChrome_133 sends %v", l, chromeECH)
		}
	}
	if len(oursECH) < 2 {
		t.Fatalf("GREASE ECH lengths %v", oursECH)
	}
	if len(positions[0]) < 5 { // server_name
		t.Fatal("extension order is not shuffled")
	}
}

// writeSizes records the size of every write on a connection.
type writeSizes struct {
	net.Conn
	sizes []int
}

func (w *writeSizes) Write(b []byte) (int, error) {
	w.sizes = append(w.sizes, len(b))
	return w.Conn.Write(b)
}

// TestPersonaRecordSizing checks DESIGN14 P5b's record line: with dynamic
// sizing the first application records are about 1.2 KiB (Go's ramp), without
// it they are full 16 KiB records.
func TestPersonaRecordSizing(t *testing.T) {
	p, err := persona.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	config, _, pin := newServerTLS(t)
	for _, dynamic := range []bool{true, false} {
		// TCP rather than net.Pipe: the server's session ticket must not
		// block on a client that only writes.
		listener, err := tls.Listen("tcp4", "127.0.0.1:0", config)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, conn)
			conn.Close()
		}()
		client, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		p.Record.DynamicSizing = dynamic
		w := &writeSizes{Conn: client}
		c, err := Client(t.Context(), w, Options{Pin: pin, Persona: p, ServerName: "relay.test"})
		if err != nil {
			t.Fatal(err)
		}
		w.sizes = nil
		if _, err := c.Write(make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
		c.Close()
		listener.Close()
		first := w.sizes[0]
		if dynamic && first > 1500 || !dynamic && first < 16<<10 {
			t.Fatalf("dynamic sizing %v: first record write %d bytes", dynamic, first)
		}
	}
}

// FuzzPersonaCompile checks that every persona the grammar accepts compiles
// and builds a ClientHello without panicking.
func FuzzPersonaCompile(f *testing.F) {
	f.Add(persona.BuiltinJSON())
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := persona.Parse(data)
		if err != nil {
			return
		}
		for _, quic := range []bool{false, true} {
			spec, err := specFor(p, quic)
			if err != nil {
				t.Fatalf("valid persona does not compile: %v", err)
			}
			c := utls.UClient(nil, &utls.Config{ServerName: "relay.test"}, utls.HelloCustom)
			if err := c.ApplyPreset(spec); err != nil {
				continue // uTLS refuses some valid combinations; Client then fails closed
			}
			_ = c.BuildHandshakeState()
		}
	})
}

func TestClientRefusesInvalidPersona(t *testing.T) {
	p, _ := persona.Builtin()
	for i := range p.TCP.Extensions {
		if p.TCP.Extensions[i].Type == persona.ExtKeyShare {
			p.TCP.Extensions[i].Groups = []uint16{29}
		}
	}
	client, server := net.Pipe()
	defer server.Close()
	if _, err := Client(t.Context(), client, Options{ServerName: "relay.test", Persona: p}); err == nil {
		t.Fatal("invalid persona used")
	}
}
