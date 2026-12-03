package wg

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

// TestHTTPS3QUICPersona runs the HTTPS/3 carrier with the QUIC persona on
// (DESIGN14 P2: uTLS driver, transport-parameter program, Initial layout)
// against today's relay: the tunnel carries packets, the exporter-bound
// authorization works through the driver, and the pin still refuses.
func TestHTTPS3QUICPersona(t *testing.T) {
	for _, stageB := range []bool{false, true} {
		t.Run(map[bool]string{false: "uTLS", true: "cuventls"}[stageB], func(t *testing.T) {
			if stageB && !chrometls.StageBBuilt {
				t.Skip("built without the cuvenstageb tag (chrometls refuses stage B, TestStageBNotBuiltRefuses)")
			}
			chrometls.SetQUICStageB(stageB)
			t.Cleanup(func() { chrometls.SetQUICStageB(false) })
			testHTTPS3QUICPersona(t)
		})
	}
}

func testHTTPS3QUICPersona(t *testing.T) {
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false); chrometls.UsePersona(nil) })
	env := newTestEnvWithName(t, true, 0, "")
	cfg := env.cfg
	cfg.ServerName = ""
	cfg.RootCAs = nil
	digest := sha256.Sum256(env.leaf)
	cfg.CertificatePin = digest[:]
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	tunnel.Close()

	wrong := cfg
	pin := digest
	pin[0] ^= 1
	wrong.CertificatePin = pin[:]
	if bad, err := Open(ctx, wrong, 1280); err == nil {
		bad.Close()
		t.Fatal("persona QUIC accepted a certificate that does not match the pin")
	} else if !errors.Is(err, errCertificatePin) {
		t.Fatalf("wanted the pin error, got %v", err)
	}

	// A persona that cannot be applied fails the carrier: never a stock
	// QUIC handshake in its place.
	p, _ := persona.Builtin()
	p.Initial.SCIDLength = 0
	chrometls.UsePersona(p)
	if bad, err := Open(ctx, cfg, 1280); err == nil {
		bad.Close()
		t.Fatal("dialed with a persona that cannot be applied")
	}
}
