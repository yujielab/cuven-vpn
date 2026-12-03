//go:build advlab

package classify

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// pageBytes is the page the baseline loads and the tunnel's inner workload carries: one 40 KB response to a small
// request.
const pageBytes = 40 << 10

// browserScript loads one page in Playwright's Chromium over HTTP/3 only (QUIC forced for the relay's origin, the
// test certificate's key pinned), then closes.
const browserScript = `
const { chromium } = require('playwright');
(async () => {
  const [url, origin, spki, quic] = process.argv.slice(2);
  const browser = await chromium.launch({ args: [
    ...(quic === 'tcp' ? ['--disable-quic'] : ['--enable-quic', '--origin-to-force-quic-on=' + origin]),
    '--ignore-certificate-errors-spki-list=' + spki, '--disable-background-networking',
    '--no-proxy-server', '--host-resolver-rules=MAP localhost 127.0.0.1' ] });
  const page = await browser.newPage();
  const resp = await page.goto(url, { waitUntil: 'load', timeout: 15000 });
  console.log(resp.status(), resp.headers()['alt-svc'] || '', await page.evaluate(() => performance.getEntriesByType('navigation')[0].nextHopProtocol));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
`

// browserTrace loads the page once in Chromium through a relay with delay each way and returns the relay's trace.
func browserTrace(name string, cert tls.Certificate, delay time.Duration) (*trace.Trace, string, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, "", err
	}
	page := strings.Repeat("<p>Solomon field lab baseline page.</p>\n", pageBytes/40)
	server := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(page))
		}),
	}
	go func() { _ = server.Serve(udp) }()
	defer server.Close()
	relay, err := NewRelay(udp.LocalAddr().String(), delay)
	if err != nil {
		return nil, "", err
	}
	defer relay.Close()
	port := relay.Addr()[strings.LastIndex(relay.Addr(), ":")+1:]
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, "", err
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	dir, err := os.MkdirTemp("", "fieldlab-browser")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "load.js")
	if err := os.WriteFile(script, []byte(browserScript), 0o600); err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", script, "https://localhost:"+port+"/", "localhost:"+port,
		base64.StdEncoding.EncodeToString(spki[:]), "quic")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "NODE_PATH="+nodePath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, string(out), fmt.Errorf("chromium: %w", err)
	}
	time.Sleep(2 * delay)
	return relay.Trace(trace.Meta{Name: name, Label: "chromium-h3", Source: trace.SourceInProcess,
		Notes: "Playwright Chromium, one 40 KB page over HTTP/3 to a loopback server via the field lab relay"}), string(out), nil
}

// nodePath finds the global node_modules that holds playwright.
func nodePath() string {
	out, err := exec.Command("npm", "root", "-g").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// quicGoTrace loads the same page with a stock quic-go HTTP/3 client through the relay: the positive control (a
// non-browser QUIC stack should read separable from Chromium).
func quicGoTrace(name string, cert tls.Certificate, delay time.Duration) (*trace.Trace, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	page := strings.Repeat("<p>Solomon field lab baseline page.</p>\n", pageBytes/40)
	server := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(page))
		}),
	}
	go func() { _ = server.Serve(udp) }()
	defer server.Close()
	relay, err := NewRelay(udp.LocalAddr().String(), delay)
	if err != nil {
		return nil, err
	}
	defer relay.Close()
	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + relay.Addr() + "/")
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	time.Sleep(2 * delay)
	return relay.Trace(trace.Meta{Name: name, Label: "quicgo-h3", Source: trace.SourceInProcess,
		Notes: "stock quic-go HTTP/3 client, the same page and path (positive control)"}), nil
}

// browserTCPTrace loads the page once in Chromium over TLS on TCP (HTTP/2, QUIC off) through a TCPRelay with delay
// each way: the baseline of the TCP carrier.
func browserTCPTrace(name string, cert tls.Certificate, delay time.Duration) (*trace.Trace, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	page := strings.Repeat("<p>Solomon field lab baseline page.</p>\n", pageBytes/40)
	server := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(page))
		}),
	}
	go func() { _ = server.ServeTLS(ln, "", "") }()
	defer server.Close()
	relay, err := NewTCPRelay(ln.Addr().String(), delay)
	if err != nil {
		return nil, "", err
	}
	defer relay.Close()
	port := relay.Addr()[strings.LastIndex(relay.Addr(), ":")+1:]
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, "", err
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	dir, err := os.MkdirTemp("", "fieldlab-browser")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "load.js")
	if err := os.WriteFile(script, []byte(browserScript), 0o600); err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", script, "https://localhost:"+port+"/", "localhost:"+port,
		base64.StdEncoding.EncodeToString(spki[:]), "tcp")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "NODE_PATH="+nodePath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, string(out), fmt.Errorf("chromium: %w", err)
	}
	time.Sleep(2 * delay)
	return relay.Trace(trace.Meta{Name: name, Label: "chromium-h2", Source: trace.SourceInProcess,
		Notes: "Playwright Chromium, one 40 KB page over HTTP/2 on TLS/TCP to a loopback server via the field lab relay"}), string(out), nil
}
