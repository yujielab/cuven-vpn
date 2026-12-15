//go:build advlab

package wg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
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
//   - h3:      quic-go's HTTP/3 client fetching / and one more path (CUVEN_SPEC_TELL_ARMS adds it; not a browser);
//   - flight:  the browser-template opening plus the browser flight, the client's (SetBrowserFlight) and the relay's
//     (HTTPS3Options.BrowserAnswer); flight-spec: the same with the speculative first flight (the final row).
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
	site, err := cuventransport.GenerateDecoySite(cuventransport.V2Seed("cuven final tell check, fixed seed"), time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}

	capture := func(arm string, i int) *trace.Trace {
		// flight: the browser flight, the client's (CUVEN_BROWSER_FLIGHT) and the relay's (-browser-answer).
		flight := strings.HasPrefix(arm, "flight")
		env := specStartWith(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc),
			cuventransport.HTTPS3Options{DecoySite: site, BrowserAnswer: flight})
		SetSpeculativeFirstFlight(arm == "spec" || strings.HasSuffix(arm, "-spec"))
		// Stealth arms: off plus the Chrome QUIC persona, plus the 智能 neural size shaper, or both.
		persona := strings.Contains(arm, "persona")
		SetBrowserOpening(strings.Contains(arm, "template") || flight)
		defer SetBrowserOpening(false)
		SetBrowserFlight(flight)
		defer SetBrowserFlight(false)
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
		if arm == "hy2" {
			// Hysteria 2 with Salamander behind its own forwarder (same delay, same observer).
			env.quic.observe.Store(nil)
			tellHysteria(t, ctx, &observe, echo)
		}
		switch arm {
		case "hy2":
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
		case "off", "spec", "persona", "shaper", "persona-shaper", "template", "template-persona", "flight", "flight-spec":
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
		{"persona", "browser"}, {"shaper", "browser"}, {"persona-shaper", "browser"},
		{"template", "browser"}, {"template-persona", "browser"}, {"template", "off"}, {"flight", "browser"},
		{"flight", "template"}, {"flight-spec", "browser"}, {"hy2", "browser"}} {
		if traces[p[0]] != nil && traces[p[1]] != nil {
			pairs = append(pairs, p)
		}
	}
	featureSets := []struct {
		name string
		f    classify.Features
	}{{"opening", classify.Opening}, {"all", all}}
	// CUVEN_SPEC_TELL_K: also the opening's first K records only (sizes with directions, and gaps), for each K
	// listed: how far into the opening a classifier must read to tell the arms apart.
	if v := os.Getenv("CUVEN_SPEC_TELL_K"); v != "" {
		for _, ks := range strings.Split(v, ",") {
			k, _ := strconv.Atoi(ks)
			featureSets = append(featureSets, struct {
				name string
				f    classify.Features
			}{fmt.Sprintf("first %d", k), openingFirst(k)})
		}
	}
	for _, pair := range pairs {
		for _, fs := range featureSets {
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

// openingFirst is classify.Opening read over the first k records only.
func openingFirst(k int) classify.Features {
	return func(t *trace.Trace) []float64 {
		v := make([]float64, 2*k)
		for i, r := range t.Records {
			if i == k {
				break
			}
			v[i] = float64(r.Size) * float64(r.Dir)
			if i > 0 {
				v[k+i] = (r.T - t.Records[i-1].T).Seconds() * 1000
			}
		}
		return v
	}
}

// tellHysteria runs one Hysteria 2 (Salamander) opening: a server on loopback behind a forwarder with specDelay each
// way whose datagrams observe sees, a client started with a SOCKS5 listener, and the arm's workload (one TCP
// connection to echo through SOCKS5: 517 bytes each way). CUVEN_HYSTERIA names the binary (scripts/lab
// build-rivals.sh builds it).
func tellHysteria(t *testing.T, ctx context.Context, observe *func(up bool, size int), echo string) {
	t.Helper()
	binary := os.Getenv("CUVEN_HYSTERIA")
	if binary == "" {
		t.Skip("CUVEN_HYSTERIA names the hysteria binary for the hy2 arm")
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeTellCert(t, certFile, keyFile)
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverAddr := serverUDP.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = serverUDP.Close() // hysteria binds it
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	fwd := itestForward(t, front, serverAddr)
	fwd.delay.Store(int64(specDelay))
	fwd.observe.Store(observe)
	socks, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksAddr := socks.Addr().String()
	_ = socks.Close()
	server := fmt.Sprintf("listen: %s\ntls:\n  cert: %s\n  key: %s\nauth:\n  type: password\n  password: tell\n"+
		"obfs:\n  type: salamander\n  salamander:\n    password: tellobfs\n", serverAddr, certFile, keyFile)
	client := fmt.Sprintf("server: %s\nauth: tell\ntls:\n  sni: %s\n  insecure: true\n"+
		"obfs:\n  type: salamander\n  salamander:\n    password: tellobfs\nsocks5:\n  listen: %s\n",
		front.LocalAddr(), testServerName, socksAddr)
	for name, body := range map[string]string{"server.yaml": server, "client.yaml": client} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv := exec.CommandContext(ctx, binary, "server", "-c", filepath.Join(dir, "server.yaml"))
	srv.Env = append(os.Environ(), "HYSTERIA_DISABLE_UPDATE_CHECK=1")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	time.Sleep(300 * time.Millisecond) // the server's listener
	cli := exec.CommandContext(ctx, binary, "client", "-c", filepath.Join(dir, "client.yaml"))
	cli.Env = append(os.Environ(), "HYSTERIA_DISABLE_UPDATE_CHECK=1")
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Process.Kill(); _ = cli.Wait() })
	var conn net.Conn
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if conn, err = socks5Dial(socksAddr, echo); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hysteria SOCKS5: %v", err)
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(make([]byte, 517)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 517)); err != nil {
		t.Fatal(err)
	}
}

// socks5Dial opens target through a SOCKS5 proxy without authentication.
func socks5Dial(proxy, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp4", proxy, time.Second)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		c.Close()
		return nil, err
	}
	ip := ap.Addr().As4()
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, ip[:]...)
	req = append(req, byte(ap.Port()>>8), byte(ap.Port()))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 || reply[3] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks5 refused: % x %v", reply, err)
	}
	return c, nil
}

// writeTellCert writes a self-signed ECDSA certificate for testServerName.
func writeTellCert(t *testing.T, certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: testServerName},
		DNSNames: []string{testServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}
