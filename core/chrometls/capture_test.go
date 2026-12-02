package chrometls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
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

// TestChromiumPersonaMatchesCapture compares Cuven's own TLS stack wearing the
// chromium-158-loopback persona with ClientHellos Chromium 158 sent over
// loopback: the same suites, extension set and bodies (random parts
// normalized), GREASE count and placement. Structural parity on one capture
// set, not a classifier result.
func TestChromiumPersonaMatchesCapture(t *testing.T) {
	data, err := os.ReadFile("persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	captured := capturedTCPHellos(t)
	for range 20 {
		cfg := &cuventls.Config{
			ServerName: "relay.test", InsecureSkipVerify: true, MinVersion: cuventls.VersionTLS12,
			NextProtos:       []string{"h2", "http/1.1"},
			CurvePreferences: []cuventls.CurveID{cuventls.X25519MLKEM768, cuventls.X25519, cuventls.CurveP256, cuventls.CurveP384},
			HelloTemplate:    TemplateFor(&p.TCP, cryptoRandom),
		}
		ours := rawHello(t, func(conn net.Conn) { cuventls.Client(conn, cfg).HandshakeContext(t.Context()) })
		normalizeSigalgs(ours)
		for _, c := range captured {
			if !slices.Equal(ours.suites, c.suites) || ours.greaseExts != c.greaseExts || len(ours.extensions) != len(c.extensions) {
				t.Fatalf("suites, GREASE or extension count differ: ours %x/%d/%d, Chromium %x/%d/%d",
					ours.suites, ours.greaseExts, len(ours.extensions), c.suites, c.greaseExts, len(c.extensions))
			}
			for kind, d := range c.extensions {
				if got, ok := ours.extensions[kind]; !ok || !bytes.Equal(got, d) {
					t.Fatalf("extension %#x: ours %x, Chromium %x", kind, got, d)
				}
			}
			if !isGrease(ours.order[0]) || !isGrease(ours.order[len(ours.order)-1]) {
				t.Fatal("GREASE not at both ends")
			}
		}
	}
}

// TestChromiumPersonaQUICHelloMatchesCapture does the same for the QUIC
// ClientHello on cuventls, read through quic-go patch 10's tap. The
// transport parameters (57) are left out: quic-go cannot yet write
// Chromium's set (CUVEN.md, patch 8).
func TestChromiumPersonaQUICHelloMatchesCapture(t *testing.T) {
	data, err := os.ReadFile("persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	rawCapture, err := os.ReadFile("persona/testdata/chromium-158-quic-hello.hex")
	if err != nil {
		t.Fatal(err)
	}
	capture, err := hex.DecodeString(string(bytes.TrimSpace(rawCapture)))
	if err != nil {
		t.Fatal(err)
	}
	want := shapeOfRaw(t, capture)
	config, _, pin := newServerTLS(t)
	config = config.Clone()
	config.NextProtos = []string{"h3"}
	hellos := make(chan []byte, 4)
	ln, err := quic.ListenAddr("127.0.0.1:0", config, &quic.Config{ServerHelloTap: func(_ *quic.ClientInfo, h []byte) (quic.ServerHelloDecision, error) {
		hellos <- bytes.Clone(h)
		return quic.ServerHelloDecision{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	qc, err := QUICPersonaConfig(&quic.Config{HandshakeIdleTimeout: 3 * time.Second}, QUICOptions{Pin: pin, Persona: p, StageB: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "relay.test"}, qc)
	if err != nil {
		t.Fatal(err)
	}
	conn.CloseWithError(0, "")
	got := shapeOfRaw(t, <-hellos)
	if !slices.Equal(got.suites, want.suites) || got.greaseExts != want.greaseExts {
		t.Fatalf("suites or GREASE differ: ours %x/%d, Chromium %x/%d", got.suites, got.greaseExts, want.suites, want.greaseExts)
	}
	for kind, d := range want.extensions {
		if kind == 57 {
			continue
		}
		if g, ok := got.extensions[kind]; !ok || !bytes.Equal(g, d) {
			t.Fatalf("extension %#x: ours %x, Chromium %x", kind, g, d)
		}
	}
	for kind := range got.extensions {
		if _, ok := want.extensions[kind]; !ok && kind != 41 {
			t.Fatalf("extension %#x not in Chromium's QUIC hello", kind)
		}
	}
}

// TestChromiumPersonaQUICTransportParameters dials with the whole Chromium
// persona (stage B) and compares the transport parameters the server's tap
// reads with the captured ones: the same set of ids (GREASE aside) and the
// same fixed values. Only initial_source_connection_id's length differs
// (Chromium's client SCID is empty, Cuven's 8 bytes) and max_idle_timeout
// (Cuven's dead-path setting).
func TestChromiumPersonaQUICTransportParameters(t *testing.T) {
	data, _ := os.ReadFile("persona/testdata/chromium-158-loopback.json")
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	rawCapture, _ := os.ReadFile("persona/testdata/chromium-158-quic-hello.hex")
	capture, _ := hex.DecodeString(string(bytes.TrimSpace(rawCapture)))
	want := tpOf(t, shapeOfRaw(t, capture).extensions[57])
	config, _, pin := newServerTLS(t)
	config = config.Clone()
	config.NextProtos = []string{"h3"}
	hellos := make(chan []byte, 4)
	ln, err := quic.ListenAddr("127.0.0.1:0", config, &quic.Config{EnableDatagrams: true, ServerHelloTap: func(_ *quic.ClientInfo, h []byte) (quic.ServerHelloDecision, error) {
		hellos <- bytes.Clone(h)
		return quic.ServerHelloDecision{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	qc, err := QUICPersonaConfig(&quic.Config{HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 30 * time.Second}, QUICOptions{Pin: pin, Persona: p, StageB: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{ServerName: "relay.test"}, qc)
	if err != nil {
		t.Fatal(err)
	}
	conn.CloseWithError(0, "")
	got := tpOf(t, shapeOfRaw(t, <-hellos).extensions[57])
	for id, v := range want {
		g, ok := got[id]
		switch {
		case !ok:
			t.Errorf("parameter %#x missing", id)
		case id == 0x0f || id == 0x11:
			// SCID length; version_information carries a random GREASE version.
		case !bytes.Equal(g, v):
			t.Errorf("parameter %#x = %x, Chromium %x", id, g, v)
		}
	}
	for id := range got {
		if _, ok := want[id]; !ok {
			t.Errorf("parameter %#x not in Chromium's set", id)
		}
	}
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
