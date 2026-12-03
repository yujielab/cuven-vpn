//go:build cuvenstageb

package chrometls

import (
	"bytes"
	"context"
	"crypto/tls"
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
