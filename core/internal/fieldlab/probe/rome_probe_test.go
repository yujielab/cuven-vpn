//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// enrolledRomeUsersFile writes a Rome users file (ROME-v1 §10.4) with one enrolled user and returns its path.
func enrolledRomeUsersFile(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	if _, err := crand.Read(id); err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	line := fmt.Sprintf("%s %s\n", enc.EncodeToString(id), enc.EncodeToString(pub))
	path := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRomeCarrierTProbe (R18 stealth, lab only): active probes against the relay's TCP/443 h2 listener while a
// Rome user is enrolled (opts.Rome = a RomeServer with a one-user file), using the ConformanceProber forms and the
// proxy=false criterion, over the three relay shapes.
//
// SCOPE / CAVEAT (from the lead's re-check of 85446177): this drives the SHARED core/wg tcpCarrier flight, NOT the
// real Rome client romeclient/carrier_t.go (x/net/http2 + chrometls), and at a single prober seed. It therefore
// measures the Rome-ENROLLED RELAY's probe response (which is what probe resistance is a property of), not Rome's
// own carrier-T flight. Rome's carrier T uses the same chrometls Chrome-hello persona, so the first flight is the
// same class, but Rome's carrier T is NOT measured here; do not read this as "Rome carrier T measured".
//
//	cd core && go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRomeCarrierTProbe$' -count=1 -v
func TestRomeCarrierTProbe(t *testing.T) {
	setup, err := fieldlab.NewWGSetup()
	if err != nil {
		t.Fatal(err)
	}
	setup.WGPort = freeUDPPort(t)
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan struct{})
	served := make(chan error, 1)
	go func() { served <- fieldlab.ServeWireGuard(ctx, setup, false, func() { close(ready) }) }()
	t.Cleanup(func() { cancel(); <-served })
	select {
	case <-ready:
	case err := <-served:
		t.Fatalf("the WireGuard server did not start: %v", err)
	}
	users := enrolledRomeUsersFile(t)

	// The same relay shapes as TestSolomonRealFlights, each with a Rome server (one enrolled user) attached.
	shapes := []struct {
		name string
		opts func(t *testing.T) cuventransport.HTTPS3Options
	}{
		{"no decoy, Rome enrolled", func(t *testing.T) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{Rome: newRome(t, users)}
		}},
		{"static decoy, Rome enrolled", func(t *testing.T) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t), Rome: newRome(t, users)}
		}},
		{"static decoy, Mirage compat, Rome enrolled", func(t *testing.T) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t), Mirage: cuventransport.MirageCompat, Rome: newRome(t, users)}
		}},
	}
	prober := &ConformanceProber{Wait: time.Second, Seed: 1}
	var report strings.Builder
	report.WriteString("Rome carrier-T active probe (relay TCP/443 h2 listener, Rome enrolled):\n")
	judgedAny := false
	for _, shape := range shapes {
		cap, relay := realFlights(t, setup, shape.opts(t), wg.CarrierTCP)
		first := classifyTCP(cap.tcpFlight())
		if first.Kind != TLS {
			t.Errorf("%s: the carrier-T flight classified as %v, want TLS", shape.name, first.Kind)
			continue
		}
		judged, why := prober.Probe(t.Context(), relay, first, nil)
		fmt.Fprintf(&report, "%-42s flight tls (%5d B, SNI %q)  judged proxy=%-5v %s\n", shape.name, len(first.Raw), first.SNI, judged, why)
		if judged {
			judgedAny = true
			t.Errorf("%s: the relay's TCP/443 listener was judged a proxy under active probing with Rome enrolled: %s", shape.name, why)
		}
	}
	t.Logf("\n%s", report.String())
	if judgedAny {
		t.Fatal("a Rome-enrolled relay was judged a proxy by the conformance prober")
	}
}

func newRome(t *testing.T, users string) *cuventransport.RomeServer {
	t.Helper()
	rs, err := cuventransport.NewRomeServer(cuventransport.RomeOptions{UsersFile: users})
	if err != nil {
		t.Fatalf("new rome server: %v", err)
	}
	return rs
}
