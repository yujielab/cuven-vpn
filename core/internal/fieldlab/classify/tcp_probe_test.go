//go:build advlab && sim

package classify

import (
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// TestTCPCapturesProbe checks the TCP captures run: Chromium over HTTP/2 and Solomon's TCP carrier.
func TestTCPCapturesProbe(t *testing.T) {
	if os.Getenv("CUVEN_FIELDLAB") == "" {
		t.Skip("CUVEN_FIELDLAB=1")
	}
	cert, err := testCert()
	if err != nil {
		t.Fatal(err)
	}
	b, out, err := browserTCPTrace("chromium-h2/0", cert, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Logf("chromium: %s %d records", out, len(b.Records))
	s, at, err := solomonCapture("solomon-tcp/0", "solomon-tcp", wg.CarrierTCP, cover.Off, 20*time.Millisecond, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("solomon tcp: %d records, initiation %v", len(s.Records), at)
	for i, r := range s.Records[:min(20, len(s.Records))] {
		t.Logf("%2d %12v %2v %5d %v", i, r.T, r.Dir, r.Size, r.Class)
	}
}
