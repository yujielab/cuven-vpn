//go:build fieldlab && advlab

package probe

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// TestRealityActiveProbeMultiStack (R18 stealth, lab only): harden the Reality active-probe finding against the
// stack-dependence caveat. For each borrowed-dest/reference stack — the Go lab site, caddy (a realistic Go HTTP
// server), and openssl s_server (NON-Go) — run a VLESS-REALITY server with dest = that stack and probe the relay
// against that same stack with the ReferenceProber, n=10 runs, aggregating per-probe divergence counts. If a
// divergence holds across the non-Go reference, the active-probe candidate is not an artefact of the Go lab site.
//
// Transcripts/summary go under results/rivals/active-probe/.
//
//	cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRealityActiveProbeMultiStack$' -count=1 -v -timeout 40m
func TestRealityActiveProbeMultiStack(t *testing.T) {
	xray := rivalBin(t, "xray")
	const sni = "www.fieldlab.test"
	const runs = 10

	stacks := []struct {
		name  string
		start func(t *testing.T, dir, cert, key string, port int) // starts a TLS server for sni on 127.0.0.1:port
	}{
		{"go-site", startGoSiteStack},
		{"caddy", startCaddyStack},
		{"openssl-s_server(non-Go)", startOpensslStack},
	}

	var out strings.Builder
	fmt.Fprintf(&out, "# REALITY active-probe across reference stacks (n=%d per stack)\n\n", runs)
	fmt.Fprintf(&out, "Baseline 314acd61. xray v1.260327.0, caddy v2.11.9, %s. ReferenceProber, advlab TLS/TCP/HTTP suite.\n", opensslVersion())
	fmt.Fprintf(&out, "Per-probe divergence count = runs (of %d) in which the REALITY relay differed from the reference of the same stack.\n\n", runs)

	for _, st := range stacks {
		dir := t.TempDir()
		cert, key := selfSignedCert(t, dir, sni)
		lab := configs.DefaultLab(dir)
		lab.ServerIP = "127.0.0.1"
		lab.ServerPort = freeTCPPort(t)
		lab.SitePort = freeTCPPort(t)
		lab.ServerName = sni
		stackAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.SitePort))

		st.start(t, dir, cert, key, lab.SitePort)
		if !waitTCP(stackAddr, 6*time.Second) {
			t.Errorf("%s: reference stack never came up", st.name)
			continue
		}
		setup, err := configs.Render(configs.VLESSReality, lab)
		if err != nil {
			t.Fatalf("render reality: %v", err)
		}
		rctx, rcancel := context.WithCancel(context.Background())
		execBG(t, rctx, dir, "xray-"+slugOf(st.name), xray, "run", "-c", setup.Server.Daemon.Args[2])
		relayAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.ServerPort))
		if !waitTCP(relayAddr, 6*time.Second) {
			rcancel()
			t.Errorf("%s: xray relay never came up", st.name)
			continue
		}

		suite := kindSuite(TLS)
		relayT := advprobe.Target{TCP: relayAddr, ServerName: sni, Timeout: 1500 * time.Millisecond}
		refT := advprobe.Target{TCP: stackAddr, ServerName: sni, Timeout: 1500 * time.Millisecond}
		diverge := map[string]int{}   // probe -> runs it differed (reality vs ref)
		ctrlDiverge := map[string]int{} // probe -> runs the ref differed from itself (noise floor)
		for i := 0; i < runs; i++ {
			ctx := context.Background()
			ref := advprobe.Run(ctx, refT, suite)
			for _, d := range advprobe.Diff(advprobe.Run(ctx, relayT, suite), ref) {
				diverge[probeOf(d)]++
			}
			for _, d := range advprobe.Diff(advprobe.Run(ctx, refT, suite), ref) {
				ctrlDiverge[probeOf(d)]++
			}
		}
		rcancel()

		fmt.Fprintf(&out, "## %s\n\n", st.name)
		fmt.Fprintf(&out, "| probe | REALITY-vs-ref diverged | control (ref-vs-ref) |\n|---|---|---|\n")
		keys := map[string]bool{}
		for k := range diverge {
			keys[k] = true
		}
		for k := range ctrlDiverge {
			keys[k] = true
		}
		if len(keys) == 0 {
			fmt.Fprintf(&out, "| (none) | 0 | 0 |\n")
		}
		var sorted []string
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			fmt.Fprintf(&out, "| %s | %d/%d | %d/%d |\n", k, diverge[k], runs, ctrlDiverge[k], runs)
		}
		fmt.Fprintf(&out, "\n")
		t.Logf("%s: reality-divergent probes=%v control=%v", st.name, diverge, ctrlDiverge)
	}

	path := filepath.Join("results", "rivals", "active-probe", "2026-12-08-reality-multistack.md")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s\n\n%s", path, out.String())
}

func probeOf(diff string) string { // Diff lines look like "NAME field: a | b"; take the probe name
	if i := strings.IndexByte(diff, ' '); i > 0 {
		return diff[:i]
	}
	return diff
}

func slugOf(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == ' ' || r == '(' || r == ')' {
			return '-'
		}
		return r
	}, s)
}

func startGoSiteStack(t *testing.T, dir, cert, key string, port int) {
	siteBin := buildSite(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	execBG(t, ctx, dir, "go-site", siteBin, "-https", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), "-cert", cert, "-key", key)
}

func startCaddyStack(t *testing.T, dir, cert, key string, port int) {
	caddy := rivalBin(t, "caddy-naive")
	caddyfile := filepath.Join(dir, "Caddyfile")
	cf := fmt.Sprintf("{\n  auto_https off\n  admin off\n}\nhttps://127.0.0.1:%d {\n  tls %s %s\n  respond \"ok\"\n}\n", port, cert, key)
	if err := os.WriteFile(caddyfile, []byte(cf), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	execBG(t, ctx, dir, "caddy", caddy, "run", "--config", caddyfile, "--adapter", "caddyfile")
}

func startOpensslStack(t *testing.T, dir, cert, key string, port int) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skipf("openssl absent: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	execBG(t, ctx, dir, "openssl", "openssl", "s_server", "-accept", fmt.Sprint(port),
		"-naccept", "100000", "-cert", cert, "-key", key, "-tls1_3", "-alpn", "h2,http/1.1", "-quiet")
}

func opensslVersion() string {
	out, err := exec.Command("openssl", "version").Output()
	if err != nil {
		return "openssl ?"
	}
	return strings.TrimSpace(string(out))
}
