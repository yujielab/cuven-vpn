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
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// pageBytes is the page the baselines load and the tunnel's inner transfer carries.
const pageBytes = 40 << 10

// browserScript loads one page in Playwright's Chromium, over HTTP/3 only (QUIC forced for the relay's origin) or
// over TLS/TCP (QUIC off), the relay's name mapped to loopback and the test key pinned, closes the browser (its
// close is part of the trace, as every arm's is) and prints the protocol and Chromium's version.
const browserScript = `
const { chromium } = require('playwright');
(async () => {
  const [url, origin, spki, mode, name, hold] = process.argv.slice(2);
  const browser = await chromium.launch({ args: [
    ...(mode === 'tcp' ? ['--disable-quic'] : ['--enable-quic', '--origin-to-force-quic-on=' + origin]),
    '--ignore-certificate-errors-spki-list=' + spki, '--disable-background-networking',
    '--no-proxy-server', '--host-resolver-rules=MAP ' + name + ' 127.0.0.1' ] });
  const page = await browser.newPage();
  const resp = await page.goto(url, { waitUntil: 'load', timeout: 15000 });
  const proto = await page.evaluate(() => performance.getEntriesByType('navigation')[0].nextHopProtocol);
  const version = browser.version();
  if (+hold > 0) await page.waitForTimeout(+hold); // the page stays open, idle
  await browser.close();
  console.log(resp.status(), proto, version);
})().catch(e => { console.error(e); process.exit(1); });
`

// pageServer serves the page at "/" and 404 elsewhere (a favicon request must not carry a second page), counting
// the pages served.
type pageServer struct{ pages atomic.Int32 }

func (p *pageServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	p.pages.Add(1)
	w.Header().Set("Content-Type", "text/html")
	// An empty icon link: Chromium then asks for no favicon, whose 404 would race the browser's close.
	_, _ = w.Write([]byte(`<link rel="icon" href="data:,">` + "\n"))
	_, _ = w.Write([]byte(strings.Repeat("<p>Solomon field lab baseline page.</p>\n", labPath.workload()/40)))
}

// baseline is a loopback page server behind a field lab relay: HTTP/3 (quic-go) or HTTP/2 over TLS/TCP (net/http).
type baseline struct {
	relay recorder
	pages *pageServer
	close func()
}

func startBaseline(tcp bool, cert tls.Certificate, delay time.Duration) (*baseline, error) {
	pages := &pageServer{}
	if tcp {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		server := &http.Server{Handler: pages,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}}
		go func() { _ = server.ServeTLS(ln, "", "") }()
		relay, err := NewTCPRelay(ln.Addr().String(), delay)
		if err != nil {
			_ = server.Close()
			return nil, err
		}
		return &baseline{relay: relay, pages: pages, close: func() { relay.Close(); _ = server.Close() }}, nil
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	server := &http3.Server{Handler: pages,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	go func() { _ = server.Serve(udp) }()
	relay, err := NewRelay(udp.LocalAddr().String(), delay)
	if err != nil {
		_ = server.Close()
		return nil, err
	}
	relay.SetPathMTU(labPath.mtu)
	return &baseline{relay: relay, pages: pages, close: func() { relay.Close(); _ = server.Close() }}, nil
}

// browserTrace loads the page once in Chromium (HTTP/3, or HTTP/2 when tcp) through a relay with delay each way and
// returns the relay's trace and Chromium's version.
func browserTrace(name string, tcp bool, cert tls.Certificate, delay time.Duration) (*trace.Trace, string, error) {
	b, err := startBaseline(tcp, cert, delay)
	if err != nil {
		return nil, "", err
	}
	defer b.close()
	port := b.relay.Addr()[strings.LastIndex(b.relay.Addr(), ":")+1:]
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
	mode, label, proto := "quic", "chromium-h3", "HTTP/3"
	if tcp {
		mode, label, proto = "tcp", "chromium-h2", "HTTP/2 on TLS/TCP"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second+labPath.hold)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", script, "https://"+relayName+":"+port+"/", relayName+":"+port,
		base64.StdEncoding.EncodeToString(spki[:]), mode, relayName, fmt.Sprint(labPath.hold.Milliseconds()))
	cmd.Dir = dir
	cmd.Env = append(noProxyEnv(), "NODE_PATH="+nodePath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, string(out), fmt.Errorf("chromium: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 3 || fields[0] != "200" || b.pages.pages.Load() != 1 {
		return nil, string(out), fmt.Errorf("chromium: %q, %d pages served", out, b.pages.pages.Load())
	}
	time.Sleep(3 * delay) // the close passes the relay
	return b.relay.Trace(trace.Meta{Name: name, Label: label, Source: trace.SourceInProcess,
		Notes: fmt.Sprintf("Playwright Chromium %s, one %d-byte page over %s (server quic-go/net-http), closed; field lab relay", fields[2], labPath.workload(), proto)}), fields[2], nil
}

// stockTrace loads the same page with a stock Go client through the relay, then closes it: quic-go's HTTP/3 client,
// or net/http's HTTP/2 client over TLS/TCP when tcp. It is the positive control: a non-browser stack should read
// separable from Chromium.
func stockTrace(name string, tcp bool, cert tls.Certificate, delay time.Duration) (*trace.Trace, error) {
	b, err := startBaseline(tcp, cert, delay)
	if err != nil {
		return nil, err
	}
	defer b.close()
	tlsConf := &tls.Config{InsecureSkipVerify: true, ServerName: relayName}
	var transport http.RoundTripper
	var closeTransport func()
	label, notes := "quicgo-h3", "stock quic-go HTTP/3 client"
	if tcp {
		t := &http.Transport{TLSClientConfig: tlsConf, ForceAttemptHTTP2: true}
		transport, closeTransport = t, t.CloseIdleConnections
		label, notes = "gohttp-h2", "stock net/http HTTP/2 client"
	} else {
		t := &http3.Transport{TLSClientConfig: tlsConf}
		transport, closeTransport = t, func() { _ = t.Close() }
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + b.relay.Addr() + "/")
	if err != nil {
		closeTransport()
		return nil, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	closeTransport()
	if tcp && resp.ProtoMajor != 2 {
		return nil, fmt.Errorf("stock client spoke %s", resp.Proto)
	}
	time.Sleep(3 * delay) // the close passes the relay
	return b.relay.Trace(trace.Meta{Name: name, Label: label, Source: trace.SourceInProcess,
		Notes: notes + ", the same page and path, closed (positive control)"}), nil
}

// noProxyEnv is the environment without proxy variables: the page is on loopback, and Chromium would otherwise send
// a name other than localhost to the environment's proxy.
func noProxyEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasSuffix(strings.ToLower(name), "_proxy") {
			env = append(env, kv)
		}
	}
	return env
}

// nodePath finds the global node_modules that holds playwright.
func nodePath() string {
	out, err := exec.Command("npm", "root", "-g").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// labPath is the emulated path and workload of the cell that runs, for the captures it makes; the zero value is the
// default (no path MTU, inner MSS 1200, the relay's default offer). Cells set it before capturing and reset it after.
var labPath labPathSettings

type labPathSettings struct {
	mtu   int                               // path MTU in IPv4 packet bytes on the UDP relays (0: none)
	mss   int                               // inner TCP MSS (0: 1200)
	bytes int                               // the page and the inner transfer (0: pageBytes)
	hold  time.Duration                     // after the page or transfer, how long the client stays open, idle
	relay func(*cuventransport.RelayConfig) // changes Solomon's relay configuration
	// beforeClose sees the tunnel after the transfer, before it closes (a cell's check of its counters).
	beforeClose func(*wg.Tunnel) error
}

// workload is the bytes the page and the inner transfer carry.
func (p *labPathSettings) workload() int {
	if p.bytes > 0 {
		return p.bytes
	}
	return pageBytes
}
