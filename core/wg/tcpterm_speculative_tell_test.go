//go:build advlab

package wg

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/fingerprint"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestSpeculativeOpeningTell is the opening-classifier tell check of the speculative first flight (a measurement:
// CUVEN_SPEC_TELL=1 runs it; scripts/lab/final-tell.sh drives it). An on-path observer sees a cold connect's first
// CUVEN_SPEC_TELL_WINDOW (default 350 ms) at the test forwarder (100 ms round trip; UDP payload sizes and times).
// Every arm talks to the same relay, which serves a generated decoy site:
//
//   - off:     Solomon, the speculative first flight off;
//   - spec:    Solomon, the switch on;
//   - browser: headless Chromium (fingerprint.ChromiumBinary, CUVEN_CHROMIUM) loading the decoy site's front page
//     over HTTP/3, a real browser opening against the same server;
//   - h3:      quic-go's HTTP/3 client fetching / and one more path (CUVEN_SPEC_TELL_ARMS adds it; not a browser).
//
// CUVEN_SPEC_TELL_N openings per arm (default 40), CUVEN_SPEC_TELL_OBF the Solomon arms' obfuscation level (default
// 1, the final row's obf:1), CUVEN_SPEC_TELL_OUT a directory for TELL.md and the traces (JSON lines per arm). The
// advlab battery (classify.Best) scores spec vs off, off vs browser and spec vs browser on the Opening features and
// on every feature set. The tell is "spec vs browser" scoring above "off vs browser": spec vs off alone only says
// which Solomon opening an observer sees.
func TestSpeculativeOpeningTell(t *testing.T) {
	if os.Getenv("CUVEN_SPEC_TELL") == "" {
		t.Skip("CUVEN_SPEC_TELL=1 runs the opening-classifier tell check")
	}
	n := 40
	if v := os.Getenv("CUVEN_SPEC_TELL_N"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	window := 350 * time.Millisecond
	if v := os.Getenv("CUVEN_SPEC_TELL_WINDOW"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatal(err)
		}
		window = d
	}
	obf := cover.Level(1)
	if v := os.Getenv("CUVEN_SPEC_TELL_OBF"); v != "" {
		l, _ := strconv.Atoi(v)
		obf = cover.Level(l)
	}
	arms := []string{"off", "spec", "browser"}
	if v := os.Getenv("CUVEN_SPEC_TELL_ARMS"); v != "" {
		arms = strings.Split(v, ",")
	}
	out := os.Getenv("CUVEN_SPEC_TELL_OUT")
	chromium := fingerprint.ChromiumBinary()
	saved := tcpTermSpeculative.Load()
	t.Cleanup(func() { SetSpeculativeFirstFlight(saved) })
	site, err := cuventransport.GenerateDecoySite([]byte("cuven final tell check, fixed seed"), time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}

	capture := func(arm string, i int) *trace.Trace {
		env := specStartWith(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc),
			cuventransport.HTTPS3Options{DecoySite: site})
		SetSpeculativeFirstFlight(arm == "spec")
		// Stealth arms: off plus the Chrome QUIC persona, plus the 智能 neural size shaper, or both.
		persona := strings.Contains(arm, "persona")
		chrometls.SetQUICPersona(persona)
		defer chrometls.SetQUICPersona(false)
		echo := specEchoServer(t)
		tr := &trace.Trace{Meta: trace.Meta{Name: fmt.Sprintf("spec-tell/%s/%04d", arm, i), Label: arm,
			Source: trace.SourceSynthetic}}
		var mu sync.Mutex
		var first time.Time
		observe := func(up bool, size int) {
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			if first.IsZero() {
				first = now
			}
			at := now.Sub(first)
			if at > window {
				return
			}
			dir := trace.Down
			if up {
				dir = trace.Up
			}
			tr.Records = append(tr.Records, trace.Record{T: at, Dir: dir, Size: size, Class: trace.ClassQUICShort})
		}
		env.quic.observe.Store(&observe)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		switch arm {
		case "browser":
			profile := t.TempDir()
			port := strconv.Itoa(int(env.endpoint.Port()))
			leaf, err := x509.ParseCertificate(env.leaf)
			if err != nil {
				t.Fatal(err)
			}
			spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			cmd := exec.CommandContext(ctx, chromium,
				"--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-background-networking",
				"--disable-component-update", "--disable-sync", "--disable-features=OptimizationHints,MediaRouter",
				"--user-data-dir="+profile, "--enable-quic", "--no-proxy-server", "--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(spki[:]),
				"--origin-to-force-quic-on="+testServerName+":443",
				"--host-resolver-rules=MAP "+testServerName+":443 127.0.0.1:"+port+", MAP * ~NOTFOUND",
				"--disable-domain-reliability", "--no-pings", "--virtual-time-budget=5000", "--dump-dom",
				"https://"+testServerName+"/")
			var stderr strings.Builder
			cmd.Stderr = &stderr
			for _, kv := range os.Environ() {
				if k, _, _ := strings.Cut(kv, "="); !strings.HasSuffix(strings.ToLower(k), "_proxy") {
					cmd.Env = append(cmd.Env, kv)
				}
			}
			dom, err := cmd.Output()
			if err != nil || len(dom) == 0 {
				t.Fatalf("chromium (%s): %v; dom %d bytes; seen %d datagrams; stderr: %s", chromium, err, len(dom),
					len(tr.Records), lastLines(stderr.String(), 8))
			}
		case "h3":
			rt := &http3.Transport{
				TLSClientConfig: &tls.Config{ServerName: testServerName, RootCAs: env.roots, NextProtos: []string{http3.NextProtoH3}},
				QUICConfig:      &quic.Config{},
			}
			defer rt.Close()
			client := &http.Client{Transport: rt}
			for _, path := range []string{"/", "/favicon.ico"} {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+env.endpoint.String()+path, nil)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("plain H3: %v", err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		case "off", "spec", "persona", "shaper", "persona-shaper":
			cfg := env.cfg
			cfg.Obfuscation = obf
			if strings.Contains(arm, "shaper") {
				p, err := shaping.NewProvable()
				if err != nil {
					t.Fatal(err)
				}
				cfg.SizePolicy = p
			}
			tunnel, err := Open(ctx, cfg, 1280)
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()
			device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
			conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write(make([]byte, 517)); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 517)); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("unknown arm %q", arm)
		}
		mu.Lock()
		start := first
		mu.Unlock()
		time.Sleep(time.Until(start.Add(window + 50*time.Millisecond)))
		env.quic.observe.Store(nil)
		mu.Lock()
		defer mu.Unlock()
		if len(tr.Records) == 0 {
			t.Fatalf("%s opening %d: nothing seen", arm, i)
		}
		return tr
	}

	traces := map[string][]*trace.Trace{}
	started := time.Now()
	for i := range n {
		for _, arm := range arms {
			traces[arm] = append(traces[arm], capture(arm, i))
		}
		if i == 0 {
			t.Logf("one round of %d arms took %v; %d rounds ≈ %v", len(arms), time.Since(started), n,
				time.Since(started)*time.Duration(n))
		}
	}
	var report strings.Builder
	fmt.Fprintf(&report, "# Speculative first flight: opening-classifier tell check\n\n"+
		"n=%d per arm, first %v at the test forwarder (100 ms RTT), Solomon obfuscation level %d, browser %s.\n"+
		"Battery: classify.Best (logistic, stumps), 5 folds, 200 bootstrap resamples. 「我们自己的分类器，不代表审查系统」\n\n"+
		"| Pair | Features | AUC | 95 %% interval | Model |\n|---|---|---|---|---|\n", n, window, obf, chromium)
	all := classify.Concat(classify.CUMUL, classify.Bursts, classify.Flow, classify.Opening)
	type row struct {
		Pair     string  `json:"pair"`
		Features string  `json:"features"`
		AUC      float64 `json:"auc"`
		Lo       float64 `json:"lo"`
		Hi       float64 `json:"hi"`
		Model    string  `json:"model"`
	}
	var rows []row
	var pairs [][2]string
	for _, p := range [][2]string{{"spec", "off"}, {"off", "browser"}, {"spec", "browser"}, {"off", "h3"}, {"spec", "h3"},
		{"persona", "browser"}, {"shaper", "browser"}, {"persona-shaper", "browser"}} {
		if traces[p[0]] != nil && traces[p[1]] != nil {
			pairs = append(pairs, p)
		}
	}
	for _, pair := range pairs {
		for _, fs := range []struct {
			name string
			f    classify.Features
		}{{"opening", classify.Opening}, {"all", all}} {
			model, r, err := classify.Best(classify.Samples(fs.f, traces[pair[0]], traces[pair[1]]), 5, 200, 1)
			if err != nil {
				t.Fatal(err)
			}
			line := fmt.Sprintf("| %s vs %s | %s | %.3f | %.3f – %.3f | %s |", pair[0], pair[1], fs.name, r.AUC, r.Lo, r.Hi, model)
			t.Log(line)
			rows = append(rows, row{pair[0] + " vs " + pair[1], fs.name, r.AUC, r.Lo, r.Hi, model})
			report.WriteString(line + "\n")
		}
	}
	if out == "" {
		return
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "TELL.md"), []byte(report.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	summary, err := json.Marshal(map[string]any{"n": n, "window": window.String(), "obfuscation": int(obf),
		"browser": chromium, "rows": rows})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "TELL.json"), summary, 0o644); err != nil {
		t.Fatal(err)
	}
	for arm, list := range traces {
		f, err := os.Create(filepath.Join(out, "traces-"+arm+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		enc := json.NewEncoder(f)
		for _, tr := range list {
			if err := enc.Encode(tr); err != nil {
				t.Fatal(err)
			}
		}
		_ = f.Close()
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], " | ")
}
