package chrometls

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"slices"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

// shapeOfRaw is helloShape for a raw ClientHello handshake message.
func shapeOfRaw(t *testing.T, m []byte) helloShape {
	t.Helper()
	h := m[4+2+32:]
	h = h[1+int(h[0]):]
	n := int(binary.BigEndian.Uint16(h))
	var suites []uint16
	for i := 0; i < n; i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(h[2+i:]))
	}
	h = h[2+n:]
	h = h[1+int(h[0]):]
	e := h[2 : 2+binary.BigEndian.Uint16(h)]
	ext, count := map[uint16][]byte{}, map[uint16]int{}
	var order []uint16
	for len(e) >= 4 {
		kind, l := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
		ext[kind] = e[4 : 4+l]
		count[kind]++
		order = append(order, kind)
		e = e[4+l:]
	}
	return shapeOf(t, ext, count, order, suites)
}

func normalizeSigalgs(s helloShape) {
	if d, ok := s.extensions[13]; ok {
		d = slices.Clone(d)
		for i := 2; i+1 < len(d); i += 2 {
			if isGrease(binary.BigEndian.Uint16(d[i:])) {
				d[i], d[i+1] = 0x0a, 0x0a
			}
		}
		s.extensions[13] = d
	}
}

func capturedTCPHellos(t *testing.T) []helloShape {
	t.Helper()
	f, err := os.Open("persona/testdata/chromium-158-tcp-hellos.hex")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []helloShape
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<16)
	for s.Scan() {
		raw, err := hex.DecodeString(s.Text())
		if err != nil {
			t.Fatal(err)
		}
		shape := shapeOfRaw(t, raw)
		normalizeSigalgs(shape)
		out = append(out, shape)
	}
	return out
}

// tpOf parses transport parameters, GREASE ids merged under 27.
func tpOf(t *testing.T, b []byte) map[uint64][]byte {
	t.Helper()
	params, err := parseTransportParameters(b)
	if err != nil {
		t.Fatal(err)
	}
	out := map[uint64][]byte{}
	for _, p := range params {
		id := p.id
		if isGreaseParam(id) {
			id = 27
			out[id] = nil
			continue
		}
		out[id] = p.value
	}
	return out
}

// version_information names v1 as the chosen version, so a persona that
// sends it pins the configuration to v1 and refuses one that offers v2.
func TestVersionInformationPinsV1(t *testing.T) {
	data, err := os.ReadFile("persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Transport.VersionInformation {
		t.Fatal("the capture persona sends version_information")
	}
	o := QUICOptions{Pin: make([]byte, 32), Persona: p}
	c, err := QUICPersonaConfig(&quic.Config{}, o)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Versions, []quic.Version{quic.Version1}) {
		t.Fatalf("versions %v", c.Versions)
	}
	if _, err := QUICPersonaConfig(&quic.Config{Versions: []quic.Version{quic.Version2, quic.Version1}}, o); err == nil {
		t.Fatal("a v2 configuration accepted version_information naming v1")
	}
}

// TestClientUsesActivePersona: Client without Options.Persona wears the
// persona UsePersona set, not the built-in.
func TestClientUsesActivePersona(t *testing.T) {
	data, err := os.ReadFile("persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	hello := func() map[uint16][]byte {
		ext, _ := captureHello(t, func(c net.Conn) {
			Client(context.Background(), c, Options{ServerName: "relay.test"})
		})
		return ext
	}
	if _, ok := hello()[4832]; ok {
		t.Fatal("the built-in sends extension 4832")
	}
	UsePersona(p)
	defer UsePersona(nil)
	if _, ok := hello()[4832]; !ok {
		t.Fatal("Client ignored the active persona")
	}
}
