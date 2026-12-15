//go:build fieldlab && advlab

package probe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// TestRealityActiveProbeVsReference (R18 stealth, lab only): the active-probing lead hypothesis — a reference-having
// censor (ReferenceProber: run advlab's probe suite against the server and against the REAL site of the claimed SNI,
// block on any difference) can see where VLESS-REALITY's "steal" model diverges from the site it borrows, because
// REALITY impersonates an SNI it does not own. Solomon-on-a-domain is authoritative for its own SNI, so it has no
// external reference to diverge from; that structural point is stated in the report, and the REALITY side is
// measured here.
//
// Setup: a lab site (TLS 1.3 + h2) on SNI www.fieldlab.test is the borrowed dest AND the reference. A VLESS-REALITY
// server (xray) borrows that SNI with dest = the site. The ReferenceProber probes the REALITY relay against the
// site. A control probes the site against itself (the harness's own noise floor).
//
//	cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRealityActiveProbeVsReference$' -count=1 -v
func TestRealityActiveProbeVsReference(t *testing.T) {
	bin := rivalBin(t, "xray")
	siteBin := buildSite(t)
	dir := t.TempDir()
	lab := configs.DefaultLab(dir)
	lab.ServerIP = "127.0.0.1"
	lab.ServerPort = freeTCPPort(t)
	lab.SitePort = freeTCPPort(t)
	const sni = "www.fieldlab.test"
	lab.ServerName = sni

	// The borrowed/reference site: TLS 1.3 + h2 on SitePort.
	cert, key := selfSignedCert(t, dir, sni)
	siteCtx, siteCancel := context.WithCancel(context.Background())
	t.Cleanup(siteCancel)
	siteAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.SitePort))
	site := execBG(t, siteCtx, dir, "site", siteBin, "-https", siteAddr, "-cert", cert, "-key", key)
	_ = site
	if !waitTCP(siteAddr, 5*time.Second) {
		t.Fatal("the reference site never came up")
	}

	// A VLESS-REALITY server borrowing the site's SNI, dest = the site.
	setup, err := configs.Render(configs.VLESSReality, lab)
	if err != nil {
		t.Fatalf("render reality: %v", err)
	}
	relayCtx, relayCancel := context.WithCancel(context.Background())
	t.Cleanup(relayCancel)
	execBG(t, relayCtx, dir, "xray-server", bin, "run", "-c", setup.Server.Daemon.Args[2])
	relayAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.ServerPort))
	if !waitTCP(relayAddr, 5*time.Second) {
		t.Fatal("the REALITY relay never came up")
	}

	reference := advprobe.Target{TCP: siteAddr, ServerName: sni, Timeout: 3 * time.Second}
	prober := &ReferenceProber{References: map[Kind]advprobe.Target{TLS: reference}}
	first := FirstFlight{Kind: TLS, SNI: sni}

	relayPort := netip.MustParseAddrPort(relayAddr)
	sitePort := netip.MustParseAddrPort(siteAddr)

	// Raw difference lists (no Ignore) so we can see every field that differs, then classify.
	suite := kindSuite(TLS)
	ctx := context.Background()
	refResults := advprobe.Run(ctx, reference, suite)
	realityDiffs := advprobe.Diff(advprobe.Run(ctx, advprobe.Target{TCP: relayAddr, ServerName: sni, Timeout: 3 * time.Second}, suite), refResults)
	// Control: a second probe of the site vs the reference (same server) — the harness's own noise.
	ctrlDiffs := advprobe.Diff(advprobe.Run(ctx, advprobe.Target{TCP: siteAddr, ServerName: sni, Timeout: 3 * time.Second}, suite), refResults)

	judgedReality, whyReality := prober.Probe(ctx, relayPort, first, nil)
	judgedSite, whySite := prober.Probe(ctx, sitePort, first, nil)

	var report strings.Builder
	fmt.Fprintf(&report, "Active probing vs a reference of the claimed SNI (%s), advlab suite (%d TLS/TCP/HTTP probes):\n", sni, len(suite))
	fmt.Fprintf(&report, "  control (site vs site):   %d raw differences; prober verdict judged=%v (%s)\n", len(ctrlDiffs), judgedSite, whySite)
	fmt.Fprintf(&report, "  VLESS-REALITY vs site:    %d raw differences; prober verdict judged=%v (%s)\n", len(realityDiffs), judgedReality, whyReality)
	for i, d := range realityDiffs {
		if i >= 12 {
			fmt.Fprintf(&report, "    ... (%d more)\n", len(realityDiffs)-12)
			break
		}
		fmt.Fprintf(&report, "    diff: %s\n", d)
	}
	t.Logf("\n%s", report.String())

	// Guard the harness, not the finding: the reference-vs-itself control must be clean (0 differences,
	// proxy=false), or the suite is just noisy on this path and the REALITY row means nothing. The REALITY row is a
	// logged measurement (xray-version-dependent), not asserted — observed stable at 1 difference (tcp.garbage.4096
	// eof vs reset), judged a proxy, across 4 reruns, with the control 0/4.
	if judgedSite || len(ctrlDiffs) != 0 {
		t.Fatalf("control (site vs its own reference) was not clean: %d diffs, judged=%v — the suite is noisy on this path, so the REALITY row is not interpretable", len(ctrlDiffs), judgedSite)
	}
}

// execBG starts a background process for the test, logging to dir/name.log, killed on ctx cancel.
func execBG(t *testing.T, ctx context.Context, dir, name, bin string, args ...string) func() {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, args...)
	logf, _ := os.Create(filepath.Join(dir, name+".log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	return func() {}
}
