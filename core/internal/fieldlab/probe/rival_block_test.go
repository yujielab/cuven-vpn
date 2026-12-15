//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"crypto/tls"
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
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// freeTCPPort returns a TCP port that was free a moment ago (a lab best effort, same TOCTOU as freeUDPPort).
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return int(netip.MustParseAddrPort(l.Addr().String()).Port())
}

// buildSite builds configs/site once per test and returns its path.
func buildSite(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "site")
	if o, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", out, "../configs/site").CombinedOutput(); err != nil {
		t.Fatalf("build site: %v\n%s", err, o)
	}
	return out
}

// socks5Connect opens a no-auth SOCKS5 CONNECT to target through the proxy at socks and returns the tunneled conn.
func socks5Connect(socks string, target netip.AddrPort) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", socks, 2*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("socks method reply %v err %v", rep, err)
	}
	a4 := target.Addr().As4()
	req := []byte{0x05, 0x01, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], byte(target.Port() >> 8), byte(target.Port())}
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("socks connect reply %v err %v", reply, err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// R18 stealth, lab only: drive the real rival binaries through the same censor the Solomon cells use, to turn the
// rival side of the transport-diversity claim from argued into measured. The binaries come from the matrix harness
// (scripts/lab/build-rivals.sh, pinned in core/internal/fieldlab/versions.txt); FIELDLAB_BIN names their directory.
// Everything runs on loopback (no netns): the real rival server and client as separate processes, with one of the
// probe proxies between them (the same gfwProxy / tcpBlockedProxy the Solomon cells use). A zero-value censor is a
// clean pass-through, the positive control that proves 0 bytes means blocked, not a broken setup.
//
// SCOPE / CAVEAT (lead's re-check of 85446177): the "standing QUIC/UDP block" here is QUICInitialBlock(nil), a
// QUIC-INITIAL PARSER, not a UDP-wide block. HY2 is run with obfs OFF, so it looks like plain QUIC and is parsed;
// HY2+Salamander (its prescribed mode for QUIC-blocking networks) would PASS this censor, as would WireGuard-shaped
// UDP. These cells therefore show transport-family behaviour under an Initial parser, NOT a UDP-wide block, and do
// not by themselves establish a censorship lead. The fair UDP-wide-block / Salamander / urltest comparison is the
// robustness track's. See docs/research/R18-stealth.md §2.

func rivalBin(t *testing.T, name string) string {
	t.Helper()
	dir := os.Getenv("FIELDLAB_BIN")
	if dir == "" {
		dir = filepath.Join(os.Getenv("HOME"), ".cache", "cuven-fieldlab", "bin")
	}
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("no %s binary in %s (set FIELDLAB_BIN; build with scripts/lab/build-rivals.sh): %v", name, dir, err)
	}
	return p
}

// bulkTarget serves n bytes to each TCP connection, then closes: the inner target the tunnel carries.
func bulkTarget(t *testing.T, n int) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, io.LimitReader(zeroReader{}, int64(n)))
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// dialThroughSOCKS connects to socks, CONNECTs to target, sends one byte and reads up to want bytes, returning the
// time to the first byte back and the bytes read. A failure (no tunnel) returns the error.
func dialThroughSOCKS(socks string, target netip.AddrPort, want int, timeout time.Duration) (time.Duration, int, error) {
	deadline := time.Now().Add(timeout)
	start := time.Now()
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := socks5Connect(socks, target)
		if err != nil {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		conn.SetDeadline(time.Now().Add(timeout))
		conn.Write([]byte{0})
		buf := make([]byte, want)
		firstByte := time.Time{}
		got := 0
		for got < want {
			n, err := conn.Read(buf[got:])
			if n > 0 && firstByte.IsZero() {
				firstByte = time.Now()
			}
			got += n
			if err != nil {
				break
			}
		}
		conn.Close()
		if got > 0 {
			return firstByte.Sub(start), got, nil
		}
		lastErr = fmt.Errorf("connected but read 0 bytes")
		time.Sleep(150 * time.Millisecond)
	}
	return time.Since(start), 0, lastErr
}

// waitTCP waits until addr accepts a TCP connection (the client's SOCKS port is up).
func waitTCP(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// TestRivalHysteriaUnderBlocks (R18 stealth, lab only): Hysteria 2 (BBR, no obfs) through the probe proxies.
//
//	cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRivalHysteriaUnderBlocks$' -count=1 -v
func TestRivalHysteriaUnderBlocks(t *testing.T) {
	bin := rivalBin(t, "hysteria")
	dir := t.TempDir()
	lab := configs.DefaultLab(dir)
	lab.ServerIP = "127.0.0.1"
	lab.ServerPort = int(freeUDPPort(t))
	lab.SOCKSPort = int(freeUDPPort(t))
	setup, err := configs.Render(configs.Hysteria2BBR, lab)
	if err != nil {
		t.Fatalf("render hysteria: %v", err)
	}
	target := bulkTarget(t, 64<<10)

	// The shared hysteria server on ServerPort; each cell puts a proxy in front and runs a fresh client.
	serverCfg := setup.Server.Daemon.Args[2]
	srvCtx, srvCancel := context.WithCancel(context.Background())
	t.Cleanup(srvCancel)
	srv := exec.CommandContext(srvCtx, bin, "server", "-c", serverCfg)
	srv.Env = append(os.Environ(), setup.Server.Daemon.Env...)
	srvLog, _ := os.Create(filepath.Join(dir, "hy-server.log"))
	srv.Stdout, srv.Stderr = srvLog, srvLog
	if err := srv.Start(); err != nil {
		t.Fatalf("start hysteria server: %v", err)
	}
	time.Sleep(500 * time.Millisecond) // a UDP listener cannot be probed by dial; give it a moment

	clientCfg, err := os.ReadFile(setup.Client.Daemon.Args[2])
	if err != nil {
		t.Fatal(err)
	}

	cell := func(name string, proxyAddr netip.AddrPort) (time.Duration, int, error) {
		// Point a fresh client at the proxy, on a fresh SOCKS port.
		socksPort := int(freeUDPPort(t))
		socks := net.JoinHostPort("127.0.0.1", fmt.Sprint(socksPort))
		cfg := strings.ReplaceAll(string(clientCfg), net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.ServerPort)), proxyAddr.String())
		cfg = strings.ReplaceAll(cfg, net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.SOCKSPort)), socks)
		slug := strings.Map(func(r rune) rune {
			if r == '/' || r == ' ' || r == '(' || r == ')' {
				return '-'
			}
			return r
		}, name)
		cp := filepath.Join(dir, slug+"-client.yaml")
		if err := os.WriteFile(cp, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		cctx, ccancel := context.WithCancel(context.Background())
		defer ccancel()
		cl := exec.CommandContext(cctx, bin, "client", "-c", cp)
		cl.Env = append(os.Environ(), setup.Client.Daemon.Env...)
		clLog, _ := os.Create(filepath.Join(dir, name+"-client.log"))
		cl.Stdout, cl.Stderr = clLog, clLog
		if err := cl.Start(); err != nil {
			t.Fatalf("start hysteria client: %v", err)
		}
		if !waitTCP(socks, 8*time.Second) {
			return 0, 0, fmt.Errorf("client SOCKS %s never came up", socks)
		}
		return dialThroughSOCKS(socks, target, 8<<10, 12*time.Second)
	}

	relay := netip.MustParseAddrPort(net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.ServerPort)))
	report := &strings.Builder{}
	fmt.Fprintf(report, "Hysteria 2 (BBR, no obfs) through the probe proxies, target 64 KiB:\n| cell | ttfb | bytes | carried |\n|---|---|---|---|\n")
	run := func(name string, proxy netip.AddrPort) (int, error) {
		ttfb, got, err := cell(name, proxy)
		carried := got > 0
		if err != nil && got == 0 {
			fmt.Fprintf(report, "| %s | — | 0 | NO (%v) |\n", name, err)
		} else {
			fmt.Fprintf(report, "| %s | %v | %d | %v |\n", name, ttfb.Round(time.Millisecond), got, carried)
		}
		return got, err
	}

	// Control: clean pass-through (zero-value censor censors nothing) — proves the wiring carries data.
	ctrl := startGFWProxy(t, relay, NewCensor(Rules{}))
	gotCtrl, _ := run("control (no censor)", ctrl.addr)

	// UDP/QUIC block: every QUIC Initial dropped. Hysteria is UDP-only, so it must carry nothing.
	blk := startGFWProxy(t, relay, NewCensor(QUICInitialBlock(nil).Rules))
	gotBlk, _ := run("standing QUIC/UDP block", blk.addr)

	// TCP block, UDP open: Hysteria is UDP-only, so it survives (the tie case, not a Solomon lead).
	tcpblk := startTCPBlockedProxy(t, relay)
	gotTCP, _ := run("TCP blocked, UDP open", tcpblk.addr)

	t.Logf("\n%s", report.String())
	if gotCtrl == 0 {
		t.Fatalf("control carried 0 bytes: the hysteria wiring is broken, not blocked (see %s)", dir)
	}
	if gotBlk != 0 {
		t.Errorf("hysteria carried %d bytes under a QUIC/UDP block; expected 0 (UDP-only)", gotBlk)
	}
	if gotTCP == 0 {
		t.Errorf("hysteria carried 0 bytes with only TCP blocked; expected it to survive on UDP")
	}
}

// selfSignedCert writes an ECDSA P-256 self-signed cert and key (PEM) for name into dir and returns their paths.
func selfSignedCert(t *testing.T, dir, name string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "site-cert.pem")
	keyPath = filepath.Join(dir, "site-key.pem")
	cf, _ := os.Create(certPath)
	pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	cf.Close()
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	kf, _ := os.Create(keyPath)
	pem.Encode(kf, &pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	kf.Close()
	return certPath, keyPath
}

// TestRivalRealityUnderBlocks (R18 stealth, lab only): VLESS + REALITY (Xray) through the probe proxies. REALITY is
// TCP-only, so it survives a UDP/QUIC block (the tie) and dies under a TCP block (the dominance half of the claim).
//
//	cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRivalRealityUnderBlocks$' -count=1 -v
func TestRivalRealityUnderBlocks(t *testing.T) {
	bin := rivalBin(t, "xray")
	siteBin := buildSite(t)
	dir := t.TempDir()
	lab := configs.DefaultLab(dir)
	lab.ServerIP = "127.0.0.1"
	lab.ServerPort = freeTCPPort(t)
	lab.SitePort = freeTCPPort(t)
	lab.SOCKSPort = freeTCPPort(t)
	setup, err := configs.Render(configs.VLESSReality, lab)
	if err != nil {
		t.Fatalf("render reality: %v", err)
	}
	target := bulkTarget(t, 64<<10)

	// The REALITY dest: a TLS 1.3 + h2 site at SitePort, with a self-signed cert for ServerName.
	cert, key := selfSignedCert(t, dir, lab.ServerName)
	siteCtx, siteCancel := context.WithCancel(context.Background())
	t.Cleanup(siteCancel)
	site := exec.CommandContext(siteCtx, siteBin, "-https", net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.SitePort)), "-cert", cert, "-key", key)
	siteLog, _ := os.Create(filepath.Join(dir, "site.log"))
	site.Stdout, site.Stderr = siteLog, siteLog
	if err := site.Start(); err != nil {
		t.Fatalf("start site: %v", err)
	}
	if !waitTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.SitePort)), 5*time.Second) {
		t.Fatal("the REALITY dest site never came up")
	}

	// The shared xray server on ServerPort.
	srvCtx, srvCancel := context.WithCancel(context.Background())
	t.Cleanup(srvCancel)
	srv := exec.CommandContext(srvCtx, bin, "run", "-c", setup.Server.Daemon.Args[2])
	srvLog, _ := os.Create(filepath.Join(dir, "xray-server.log"))
	srv.Stdout, srv.Stderr = srvLog, srvLog
	if err := srv.Start(); err != nil {
		t.Fatalf("start xray server: %v", err)
	}
	if !waitTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.ServerPort)), 5*time.Second) {
		t.Fatal("the xray server never came up")
	}
	clientCfg, err := os.ReadFile(setup.Client.Daemon.Args[2])
	if err != nil {
		t.Fatal(err)
	}

	cell := func(name string, proxyAddr netip.AddrPort) (time.Duration, int, error) {
		socksPort := freeTCPPort(t)
		socks := net.JoinHostPort("127.0.0.1", fmt.Sprint(socksPort))
		// Patch the client's vnext port (server endpoint) to the proxy and the SOCKS inbound port.
		cfg := strings.ReplaceAll(string(clientCfg), fmt.Sprintf("\"port\": %d", lab.ServerPort), fmt.Sprintf("\"port\": %d", proxyAddr.Port()))
		cfg = strings.ReplaceAll(cfg, fmt.Sprintf("\"listen_port\": %d", lab.SOCKSPort), fmt.Sprintf("\"listen_port\": %d", socksPort))
		cfg = strings.ReplaceAll(cfg, fmt.Sprintf("\"port\": %d", lab.SOCKSPort), fmt.Sprintf("\"port\": %d", socksPort))
		slug := strings.Map(func(r rune) rune {
			if r == '/' || r == ' ' || r == '(' || r == ')' {
				return '-'
			}
			return r
		}, name)
		cp := filepath.Join(dir, slug+"-client.json")
		if err := os.WriteFile(cp, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		cctx, ccancel := context.WithCancel(context.Background())
		defer ccancel()
		cl := exec.CommandContext(cctx, bin, "run", "-c", cp)
		clLog, _ := os.Create(filepath.Join(dir, slug+"-client.log"))
		cl.Stdout, cl.Stderr = clLog, clLog
		if err := cl.Start(); err != nil {
			t.Fatalf("start xray client: %v", err)
		}
		if !waitTCP(socks, 8*time.Second) {
			return 0, 0, fmt.Errorf("client SOCKS %s never came up", socks)
		}
		return dialThroughSOCKS(socks, target, 8<<10, 12*time.Second)
	}

	relay := netip.MustParseAddrPort(net.JoinHostPort("127.0.0.1", fmt.Sprint(lab.ServerPort)))
	report := &strings.Builder{}
	fmt.Fprintf(report, "VLESS + REALITY (Xray) through the probe proxies, target 64 KiB:\n| cell | ttfb | bytes | carried |\n|---|---|---|---|\n")
	run := func(name string, proxy netip.AddrPort) int {
		ttfb, got, err := cell(name, proxy)
		if err != nil && got == 0 {
			fmt.Fprintf(report, "| %s | — | 0 | NO (%v) |\n", name, err)
		} else {
			fmt.Fprintf(report, "| %s | %v | %d | %v |\n", name, ttfb.Round(time.Millisecond), got, got > 0)
		}
		return got
	}

	ctrl := startGFWProxy(t, relay, NewCensor(Rules{}))
	gotCtrl := run("control (no censor)", ctrl.addr)
	blk := startGFWProxy(t, relay, NewCensor(QUICInitialBlock(nil).Rules))
	gotBlk := run("standing QUIC/UDP block", blk.addr)
	tcpblk := startTCPBlockedProxy(t, relay)
	gotTCP := run("TCP blocked, UDP open", tcpblk.addr)

	t.Logf("\n%s", report.String())
	if gotCtrl == 0 {
		t.Fatalf("control carried 0 bytes: the REALITY wiring is broken, not blocked (see %s)", dir)
	}
	if gotBlk == 0 {
		t.Errorf("REALITY carried 0 bytes under a QUIC/UDP block; expected it to survive on TCP")
	}
	if gotTCP != 0 {
		t.Errorf("REALITY carried %d bytes with TCP blocked; expected 0 (TCP-only)", gotTCP)
	}
}

// TestRivalPlainH3UnderBlocks (R18 stealth, lab only): plain HTTP/3 (vendored quic-go/http3, the classcell's
// plain-h3) is QUIC/UDP-only. In-process server + client with a probe proxy between them. Under a QUIC/UDP block it
// carries nothing; under a TCP block it is unaffected but has no TCP transport to use, so the "TCP blocked" cell is
// not meaningful for it (QUIC is open there) — the point is the QUIC/UDP block, where it dies.
//
//	cd core && go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRivalPlainH3UnderBlocks$' -count=1 -v
func TestRivalPlainH3UnderBlocks(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := selfSignedCert(t, dir, "plain-h3.test")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// Plain HTTP/3 server serving /bytes on a UDP socket.
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverPort := netip.MustParseAddrPort(udp.LocalAddr().String())
	mux := http.NewServeMux()
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, io.LimitReader(zeroReader{}, 8<<10))
	})
	h3srv := &http3.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
	go h3srv.Serve(udp)
	t.Cleanup(func() { h3srv.Close(); udp.Close() })

	cellH3 := func(proxyAddr netip.AddrPort) (int, error) {
		tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "plain-h3.test"}}
		defer tr.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://%s/bytes", proxyAddr.String()), nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return len(b), nil
	}

	report := &strings.Builder{}
	fmt.Fprintf(report, "plain HTTP/3 (quic-go/http3) through the probe proxies:\n| cell | bytes | carried |\n|---|---|---|\n")
	ctrl := startGFWProxy(t, serverPort, NewCensor(Rules{}))
	gotCtrl, errCtrl := cellH3(ctrl.addr)
	fmt.Fprintf(report, "| control (no censor) | %d | %v |\n", gotCtrl, gotCtrl > 0)
	blk := startGFWProxy(t, serverPort, NewCensor(QUICInitialBlock(nil).Rules))
	gotBlk, errBlk := cellH3(blk.addr)
	carriedBlk := gotBlk > 0
	if errBlk != nil && gotBlk == 0 {
		fmt.Fprintf(report, "| standing QUIC/UDP block | 0 | NO (%v) |\n", errBlk)
	} else {
		fmt.Fprintf(report, "| standing QUIC/UDP block | %d | %v |\n", gotBlk, carriedBlk)
	}
	t.Logf("\n%s", report.String())
	if gotCtrl == 0 {
		t.Fatalf("control carried 0 bytes: the plain-H3 wiring is broken, not blocked: %v", errCtrl)
	}
	if gotBlk != 0 {
		t.Errorf("plain HTTP/3 carried %d bytes under a QUIC/UDP block; expected 0 (UDP-only)", gotBlk)
	}
}
