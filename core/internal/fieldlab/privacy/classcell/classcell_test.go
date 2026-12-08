//go:build fieldlab && advlab && tcpterm && linux

// Package classcell is the classifier cell for ENVELOPE-V4 §6 and DESIGN19 §2.3: is Solomon with the version 4
// envelope (B) or with TCP-TERM granted (C) more separable from ordinary traffic than today's version 3 (A)?
// Every arm runs the same seeded browse+bulk workload on fieldlab's runner (in-process ServeWireGuard and
// SolomonClient, the HTTPS/3 carrier, fieldlab.UDPProxy on a clean 20 Mbit/s, 80 ms path, inner MTU 1280); the
// baseline class (H) is plain HTTP/3 (quic-go's http3) with the same workload over the same path. A tcpdump on the
// client's side of the proxy is reduced to an advlab trace (capture.ReadPcap: sizes, directions, times, classes
// only). The battery (advlab/classify: CUMUL features, L2 logistic and AdaBoost stumps, stratified 5-fold, 500
// bootstrap resamples of the out-of-fold AUC) scores each arm against H, and B and C against A.
package classcell

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/h3profile"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/capture"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Arms.
const (
	ArmV3  = "solomon-v3"  // A: today's default
	ArmV4  = "solomon-v4"  // B: the version 4 envelope
	ArmTrm = "solomon-trm" // C: version 3 with TCP-TERM granted
	ArmH3  = "plain-h3"    // H: plain HTTP/3 browsing, the baseline class
	// Profile arms: any arm name with the suffix "-h3p" runs that arm with core/h3profile's size policy both ways
	// (the client's envelopes, and the relay's through NEG shp).
	ArmTrmH3P = "solomon-trm-h3p"
	ArmV3H3P  = "solomon-v3-h3p"
	// ArmHySal is a rival: Hysteria 2 (BBR, no bandwidth stated) with Salamander obfuscation, the same HTTPS/2
	// application workload through its SOCKS5 inbound. The binary is CLASSCELL_HYSTERIA.
	ArmHySal = "hysteria2-salamander"
)

// baseArm strips the profile suffix.
func baseArm(arm string) (string, bool) { return strings.CutSuffix(arm, "-h3p") }

// cleanPath is shape's clean gate path: 20 Mbit/s and 40 ms each way, a drop-tail queue of one BDP, MTU 1500.
// nestedArm strips the "-nested" suffix: the arm opens a fresh inner TLS connection (Solomon) or a fresh QUIC
// connection (plain HTTP/3) at every page load, as browsing to new hosts does, so a Solomon trace carries one
// encapsulated TLS handshake per page (Xue et al., USENIX Security 2024).
func nestedArm(arm string) (string, bool) { return strings.CutSuffix(arm, "-nested") }

var cleanPath = fieldlab.Path{Name: "clean: 20 Mbit/s, 80ms RTT, drop-tail queue = 1 BDP, path MTU 1500",
	Up:   emulate.Config{RateBps: 20e6, Delay: 40 * time.Millisecond, QueueBytes: 200_000},
	Down: emulate.Config{RateBps: 20e6, Delay: 40 * time.Millisecond, QueueBytes: 200_000}, MTU: fieldlab.DefaultMTU}

// fetcher opens one response stream of the given duration (the server sends as fast as the path allows for that
// long): the same primitive for every arm, so the workloads match.
type fetcher func(ctx context.Context, d time.Duration) error

// workload is the seeded browse+bulk sequence: 4 page loads of 3–6 parallel responses of 50–400 ms each with
// 0.3–1.5 s of think time after each, then a 2 s bulk download.
func workload(ctx context.Context, seed uint64, fetch fetcher) error {
	return runWorkload(ctx, seed, fetch, nil)
}

// Idle mode (the idle-rhythm cell, R18 efficiency's request): an arm name ending in "-idle" runs idleWorkload
// instead of the browse+bulk workload. "-keepers" before it turns on 闲置时减少心跳 (wg.EnableIdleKeepers), "-hib"
// turns on idle hibernation (R18 prototype, built with the tag hibernate) with cover off, as its lab runs it. Process-
// wide switches, one arm per process. The plain-h3 idle arm keeps quic-go's PING every 15 s, which emulates Chromium
// holding an HTTP/3 connection with one open stream.
var (
	idleMode   bool
	coverLevel = 1 // 平衡
)

// idleGaps are the idle periods after each page load: two of 90–110 s (past hibernation's 45 s and a ~120 s rekey
// within the trace) and a final 60 s.
func idleGaps(rng *rand.Rand) []time.Duration {
	return []time.Duration{90*time.Second + time.Duration(rng.IntN(20001))*time.Millisecond,
		90*time.Second + time.Duration(rng.IntN(20001))*time.Millisecond, 60 * time.Second}
}

// idleWorkload: three page loads (as workloadPages', 3–6 parallel responses of 50–400 ms), each followed by an idle
// period with the client open and no application traffic.
func idleWorkload(ctx context.Context, seed uint64, fetch fetcher) error {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	for _, gap := range idleGaps(rng) {
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 3 + rng.IntN(4) {
			d := time.Duration(50+rng.IntN(351)) * time.Millisecond
			wg.Add(1)
			go func() { defer wg.Done(); errs <- fetch(ctx, d) }()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				return err
			}
		}
		select {
		case <-time.After(gap):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// runWorkload is the arm's workload: idleWorkload in idle mode, else workloadPages.
func runWorkload(ctx context.Context, seed uint64, fetch fetcher, newPage func()) error {
	if idleMode {
		return idleWorkload(ctx, seed, fetch)
	}
	return workloadPages(ctx, seed, fetch, newPage)
}

// workloadPages is workload with newPage called before every page load and before the bulk download.
func workloadPages(ctx context.Context, seed uint64, fetch fetcher, newPage func()) error {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	for range 4 {
		if newPage != nil {
			newPage()
		}
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 3 + rng.IntN(4) {
			d := time.Duration(50+rng.IntN(351)) * time.Millisecond
			wg.Add(1)
			go func() { defer wg.Done(); errs <- fetch(ctx, d) }()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				return err
			}
		}
		time.Sleep(time.Duration(300+rng.IntN(1201)) * time.Millisecond)
	}
	if newPage != nil {
		newPage()
	}
	return fetch(ctx, 2*time.Second)
}

// appBytes counts the response bytes the workload's client reads, for the per-trace goodput sidecar.
var appBytes atomic.Int64

// cpuNow is this process's and its reaped children's CPU time (user+system): the whole lab of one trace, both
// ends and the path, for every arm alike (Hysteria 2's server and client are children).
func cpuNow() time.Duration {
	var self, kids syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &self)
	_ = syscall.Getrusage(syscall.RUSAGE_CHILDREN, &kids)
	tv := func(t syscall.Timeval) time.Duration { return time.Duration(t.Nano()) }
	return tv(self.Utime) + tv(self.Stime) + tv(kids.Utime) + tv(kids.Stime)
}

func hostIPv4() (netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if p, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(p.IP); ok && ip.Unmap().Is4() && !ip.IsLoopback() {
				return ip.Unmap(), nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no non-loopback IPv4 address for the TCP-TERM bulk server")
}

func freePort(network string) (uint16, error) {
	if network == "udp" {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		defer c.Close()
		return uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port), nil
}

// captureOn starts tcpdump on loopback for UDP port; stop ends it and returns the pcap path.
func captureOn(dir string, port uint16) (stop func() string, err error) {
	pcap := filepath.Join(dir, "client.pcap")
	cmd := exec.Command("tcpdump", "-i", "lo", "--immediate-mode", "-U", "-s", "256", "-w", pcap, "udp", "port", strconv.Itoa(int(port)))
	stderr := &strings.Builder{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	for range 100 {
		if strings.Contains(stderr.String(), "listening") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	return func() string {
		time.Sleep(200 * time.Millisecond)
		cmd.Process.Signal(os.Interrupt)
		cmd.Wait()
		return pcap
	}, nil
}

// streamHandler answers GET /stream?ms=D by sending as fast as the path allows for D milliseconds: the same
// response for the HTTP/3 baseline and the Solomon arms' HTTPS/2.
func streamHandler() http.Handler {
	chunk := make([]byte, 16<<10)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
		end := time.Now().Add(time.Duration(ms) * time.Millisecond)
		for time.Now().Before(end) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
}

// appMode is CLASSCELL_APP: "h2" (default) runs the Solomon arms' workload as HTTPS/2 requests to an origin inside
// the tunnel, the same requests and responses as the HTTP/3 baseline (browsing through a tunnel carries an
// application protocol); "raw" is the first cell's raw TCP streams.
func appMode() string {
	if m := os.Getenv("CLASSCELL_APP"); m != "" {
		return m
	}
	return "h2"
}

// serveH2 serves streamHandler over TLS (h2) on l with the setup's certificate.
func serveH2(l net.Listener, s *fieldlab.WGSetup) {
	cert, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM))
	if err != nil {
		return
	}
	srv := &http.Server{Handler: streamHandler(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}}
	srv.ServeTLS(l, "", "")
}

// runSolomon runs one Solomon trace of arm and returns the proxy's front port (the observer's server port).
func runSolomon(ctx context.Context, fullArm string, seed uint64, dir string, record func(port uint16) (func() string, error)) (string, uint16, error) {
	// The suffix "-unshaped" turns off the process-wide outer shaping (wg.FullPad and wg.WireShaping, both on by
	// default and drawing outer sizes from shaping/profile.Active()). One arm runs per process, so this is per arm.
	fullArm, unshaped := strings.CutSuffix(fullArm, "-unshaped")
	if unshaped {
		wg.SetFullPad(false)
		wg.SetWireShaping(false)
	}
	noNest, nested := nestedArm(fullArm)
	arm, profile := baseArm(noNest)
	s, err := fieldlab.NewWGSetup()
	if err != nil {
		return "", 0, err
	}
	if s.WGPort, err = freePort("udp"); err != nil {
		return "", 0, err
	}
	if s.RelayPort, err = freePort("udp"); err != nil {
		return "", 0, err
	}
	if s.RelayTCPPort, err = freePort("tcp"); err != nil {
		return "", 0, err
	}
	s.InnerMTU, s.ResultDir = 1280, dir
	s.EnvelopeV4 = arm == ArmV4
	opts := fieldlab.SolomonOptions{Carriers: []wg.Carrier{wg.CarrierHTTPS3}, Obfuscation: coverLevel, TCPTermination: arm == ArmTrm}
	if profile {
		s.RelayShaper = h3profile.Shaper{}
		opts.SizePolicy, opts.DownstreamShaping = h3profile.Policy{}, true
	}
	if arm == ArmTrm {
		// As shape's runner: the relay's egress refuses loopback, so the bulk server is on a host address.
		host, err := hostIPv4()
		if err != nil {
			return "", 0, err
		}
		l, err := net.Listen("tcp4", net.JoinHostPort(host.String(), "0"))
		if err != nil {
			return "", 0, err
		}
		s.TCPTermination, s.HostBulk = true, l.Addr().String()
		l.Close()
	}
	const innerHTTPS = 8443
	appTarget := netip.AddrPortFrom(fieldlab.ServerInner, innerHTTPS)
	if appMode() == "h2" {
		if arm == ArmTrm {
			host, err := hostIPv4()
			if err != nil {
				return "", 0, err
			}
			hl, err := net.Listen("tcp4", net.JoinHostPort(host.String(), "0"))
			if err != nil {
				return "", 0, err
			}
			defer hl.Close()
			go serveH2(hl, s)
			appTarget = hl.Addr().(*net.TCPAddr).AddrPort()
		} else {
			s.ServeInner = func(st *fieldlab.Stack) {
				if l, err := st.Listen(innerHTTPS); err == nil {
					serveH2(l, s)
				}
			}
		}
	}
	proxy, err := fieldlab.NewUDPProxy(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.RelayPort), cleanPath, seed)
	if err != nil {
		return "", 0, err
	}
	defer proxy.Close()
	s.Endpoint = proxy.Addr().String()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ready, served := make(chan struct{}), make(chan error, 1)
	go func() { served <- fieldlab.ServeWireGuard(sctx, s, true, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-served:
		return "", 0, fmt.Errorf("server: %w", err)
	case <-time.After(10 * time.Second):
		return "", 0, fmt.Errorf("server not ready")
	}
	stop, err := record(proxy.Addr().Port())
	if err != nil {
		return "", 0, err
	}
	st, closeClient, err := fieldlab.SolomonClient(sctx, s, opts)
	if err != nil {
		stop()
		return "", 0, fmt.Errorf("client: %w", err)
	}
	target := netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort)
	if arm == ArmTrm {
		target = netip.MustParseAddrPort(s.HostBulk)
	}
	if appMode() == "h2" {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(s.CertPEM))
		tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: s.ServerName},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var c net.Conn
				var err error
				for attempt := 0; attempt < 6; attempt++ {
					dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
					c, err = st.Dial(dctx, appTarget)
					dcancel()
					if err == nil {
						break
					}
				}
				return c, err
			}}
		client := &http.Client{Transport: tr}
		url := "https://" + appTarget.String() + "/stream?ms="
		var newPage func()
		if nested {
			newPage = tr.CloseIdleConnections
		}
		err = runWorkload(sctx, seed, func(ctx context.Context, d time.Duration) error {
			req, _ := http.NewRequestWithContext(ctx, "GET", url+strconv.Itoa(int(d/time.Millisecond)), nil)
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			got, err := io.Copy(io.Discard, resp.Body)
			appBytes.Add(got)
			return err
		}, newPage)
		tr.CloseIdleConnections()
		closeClient()
		return stop(), proxy.Addr().Port(), err
	}
	err = workload(sctx, seed, func(ctx context.Context, d time.Duration) error {
		var c net.Conn
		var err error
		for attempt := 0; attempt < 6; attempt++ { // as shape's runner: the first dial can race the handshake
			dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
			c, err = st.Dial(dctx, target)
			dcancel()
			if err == nil {
				break
			}
		}
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = fieldlab.Download(c, 0, d)
		return err
	})
	closeClient()
	return stop(), proxy.Addr().Port(), err
}

// runH3 runs one plain HTTP/3 trace: quic-go's http3 server on loopback behind the proxy, the same workload as
// timed response streams (GET /stream?ms=D).
func runH3(ctx context.Context, nested bool, seed uint64, dir string, record func(port uint16) (func() string, error)) (string, uint16, error) {
	s, err := fieldlab.NewWGSetup() // only for its certificate
	if err != nil {
		return "", 0, err
	}
	cert, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM))
	if err != nil {
		return "", 0, err
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return "", 0, err
	}
	srv := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}), Handler: streamHandler()}
	go srv.Serve(udp)
	defer srv.Close()
	proxy, err := fieldlab.NewUDPProxy(udp.LocalAddr().(*net.UDPAddr).AddrPort(), cleanPath, seed)
	if err != nil {
		return "", 0, err
	}
	defer proxy.Close()
	stop, err := record(proxy.Addr().Port())
	if err != nil {
		return "", 0, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(s.CertPEM))
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: s.ServerName}}
	if idleMode {
		tr.QUICConfig = &quic.Config{KeepAlivePeriod: 15 * time.Second}
	}
	defer tr.Close()
	client := &http.Client{Transport: tr}
	url := "https://" + proxy.Addr().String() + "/stream?ms="
	var newPage func()
	if nested {
		newPage = tr.CloseIdleConnections
	}
	err = runWorkload(ctx, seed, func(ctx context.Context, d time.Duration) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", url+strconv.Itoa(int(d/time.Millisecond)), nil)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		got, err := io.Copy(io.Discard, resp.Body)
		appBytes.Add(got)
		return err
	}, newPage)
	return stop(), proxy.Addr().Port(), err
}

// runHysteria runs the workload through a Hysteria 2 server and client with Salamander on both sides, the client's
// UDP crossing the same fieldlab.UDPProxy path. The application is HTTPS/2 to a host-address server, as the trm
// arm's; nested opens a fresh inner TLS connection per page load.
func runHysteria(ctx context.Context, nested bool, seed uint64, dir string, record func(port uint16) (func() string, error)) (string, uint16, error) {
	bin := os.Getenv("CLASSCELL_HYSTERIA")
	if bin == "" {
		return "", 0, fmt.Errorf("set CLASSCELL_HYSTERIA to the hysteria binary")
	}
	s, err := fieldlab.NewWGSetup() // only for its certificate
	if err != nil {
		return "", 0, err
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, []byte(s.CertPEM), 0o600); err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(keyFile, []byte(s.KeyPEM), 0o600); err != nil {
		return "", 0, err
	}
	host, err := hostIPv4()
	if err != nil {
		return "", 0, err
	}
	hl, err := net.Listen("tcp4", net.JoinHostPort(host.String(), "0"))
	if err != nil {
		return "", 0, err
	}
	defer hl.Close()
	go serveH2(hl, s)
	hyPort, err := freePort("udp")
	if err != nil {
		return "", 0, err
	}
	socksPort, err := freePort("tcp")
	if err != nil {
		return "", 0, err
	}
	const obfs = "obfs:\n  type: salamander\n  salamander:\n    password: fieldlab-salamander-password\n"
	server := fmt.Sprintf("listen: 127.0.0.1:%d\ntls:\n  cert: %s\n  key: %s\nauth:\n  type: password\n  password: fieldlab-hy-password\n%s",
		hyPort, certFile, keyFile, obfs)
	proxy, err := fieldlab.NewUDPProxy(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), hyPort), cleanPath, seed)
	if err != nil {
		return "", 0, err
	}
	defer proxy.Close()
	client := fmt.Sprintf("server: %s\nauth: fieldlab-hy-password\ntls:\n  sni: %s\n  ca: %s\n%ssocks5:\n  listen: 127.0.0.1:%d\n",
		proxy.Addr(), s.ServerName, certFile, obfs, socksPort)
	start := func(role, conf string) (func(), error) {
		file := filepath.Join(dir, "hy-"+role+".yaml")
		if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
			return nil, err
		}
		logf, err := os.Create(filepath.Join(dir, role+".log"))
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(bin, role, "-c", file)
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := cmd.Start(); err != nil {
			logf.Close()
			return nil, err
		}
		return func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); logf.Close() }, nil
	}
	stopServer, err := start("server", server)
	if err != nil {
		return "", 0, err
	}
	defer stopServer()
	stop, err := record(proxy.Addr().Port())
	if err != nil {
		return "", 0, err
	}
	stopClient, err := start("client", client)
	if err != nil {
		stop()
		return "", 0, err
	}
	defer stopClient()
	socks := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(socksPort)))
	for deadline := time.Now().Add(10 * time.Second); ; {
		if c, err := net.DialTimeout("tcp", socks, time.Second); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			stop()
			out, _ := os.ReadFile(filepath.Join(dir, "client.log"))
			return "", 0, fmt.Errorf("hysteria client not ready: %s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(s.CertPEM))
	proxyURL, _ := url.Parse("socks5://" + socks)
	tr := &http.Transport{ForceAttemptHTTP2: true, Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: s.ServerName}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}
	target := "https://" + hl.Addr().String() + "/stream?ms="
	var newPage func()
	if nested {
		newPage = tr.CloseIdleConnections
	}
	err = runWorkload(ctx, seed, func(ctx context.Context, d time.Duration) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", target+strconv.Itoa(int(d/time.Millisecond)), nil)
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		got, err := io.Copy(io.Discard, resp.Body)
		appBytes.Add(got)
		return err
	}, newPage)
	return stop(), proxy.Addr().Port(), err
}

// TestCaptureArm captures CLASSCELL_N (default 200) traces of CLASSCELL_ARM into CLASSCELL_OUT/<arm>/ (root,
// tcpdump). Seeds are 1..N, the same for every arm, so the workloads match trace by trace.
func TestCaptureArm(t *testing.T) {
	arm, out := os.Getenv("CLASSCELL_ARM"), os.Getenv("CLASSCELL_OUT")
	if arm == "" || out == "" || os.Geteuid() != 0 {
		t.Skip("set CLASSCELL_ARM and CLASSCELL_OUT and run as root")
	}
	n := 200
	if v, err := strconv.Atoi(os.Getenv("CLASSCELL_N")); err == nil && v > 0 {
		n = v
	}
	first := 1
	if v, err := strconv.Atoi(os.Getenv("CLASSCELL_FIRST")); err == nil && v > 0 {
		first = v
	}
	dir := filepath.Join(out, arm)
	run := arm
	run, idleMode = strings.CutSuffix(run, "-idle")
	if r, ok := strings.CutSuffix(run, "-keepers"); ok {
		run = r
		wg.EnableIdleKeepers(true)
	}
	if r, ok := strings.CutSuffix(run, "-hib"); ok {
		run = r
		if !enableHibernation() {
			t.Skip("-hib needs the build tag hibernate (R18 efficiency's prototype)")
		}
		coverLevel = 0
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	failed := 0
	for i := first; i < first+n; i++ {
		seed := uint64(i)
		name := filepath.Join(dir, fmt.Sprintf("%04d.jsonl", i))
		if _, err := os.Stat(name); err == nil {
			continue // resumable
		}
		work, err := os.MkdirTemp("", "classcell-")
		if err != nil {
			t.Fatal(err)
		}
		limit := time.Minute
		if idleMode {
			limit = 6 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		appBytes.Store(0)
		cpu0 := cpuNow()
		var pcap string
		var port uint16
		if b, nested := nestedArm(run); b == ArmH3 {
			pcap, port, err = runH3(ctx, nested, seed, work, func(p uint16) (func() string, error) { return captureOn(work, p) })
		} else if b == ArmHySal {
			pcap, port, err = runHysteria(ctx, nested, seed, work, func(p uint16) (func() string, error) { return captureOn(work, p) })
		} else {
			pcap, port, err = runSolomon(ctx, run, seed, work, func(p uint16) (func() string, error) { return captureOn(work, p) })
		}
		cancel()
		cpu := cpuNow() - cpu0
		got := appBytes.Load()
		if err != nil {
			failed++
			t.Logf("%s %d: %v", arm, i, err)
			os.RemoveAll(work)
			continue
		}
		f, err := os.Open(pcap)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := capture.ReadPcap(f, port, trace.Meta{Name: fmt.Sprintf("%s/%04d", arm, i), Label: arm, Source: trace.SourceInProcess, Seed: seed})
		f.Close()
		os.RemoveAll(work)
		if err != nil {
			failed++
			t.Logf("%s %d: %v", arm, i, err)
			continue
		}
		w, err := os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := trace.Write(w, tr); err != nil {
			t.Fatal(err)
		}
		w.Close()
		// Sidecar: application bytes read, wire duration, goodput over the wire duration, and lab CPU.
		meta := fmt.Sprintf(`{"app_bytes":%d,"wire_s":%.3f,"goodput_mbps":%.3f,"cpu_s":%.3f}`+"\n", got,
			tr.Duration().Seconds(), float64(got)*8/1e6/tr.Duration().Seconds(), cpu.Seconds())
		if err := os.WriteFile(strings.TrimSuffix(name, ".jsonl")+".meta.json", []byte(meta), 0o644); err != nil {
			t.Fatal(err)
		}
		up, down := tr.Bytes()
		t.Logf("%s %d: %d records, %v, %d B up, %d B down", arm, i, len(tr.Records), tr.Duration().Round(time.Millisecond), up, down)
	}
	if failed > n/10 {
		t.Errorf("%d of %d traces failed", failed, n)
	}
}

func load(t *testing.T, dir string) []*trace.Trace {
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	slices.Sort(files)
	var out []*trace.Trace
	for _, f := range files {
		r, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := trace.Read(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tr)
	}
	return out
}

// TestClassify scores the captured arms (CLASSCELL_OUT) with the battery: the oracle first (two halves of one
// synthetic model ≈ 0.5, two models ≈ 1), then each arm against plain HTTP/3, then B and C against A.
func TestClassify(t *testing.T) {
	out := os.Getenv("CLASSCELL_OUT")
	if out == "" {
		t.Skip("set CLASSCELL_OUT")
	}
	const folds, boot, seed = 5, 500, 20261207
	var b strings.Builder
	b.WriteString("| comparison | n (pos / neg) | logistic AUC [95 % CI] | AdaBoost stumps AUC [95 % CI] |\n|---|---|---|---|\n")
	row := func(name string, pos, neg []*trace.Trace) {
		samples := classify.Samples(classify.CUMUL, pos, neg)
		cells := []string{name, fmt.Sprintf("%d / %d", len(pos), len(neg))}
		for _, model := range []string{"logistic", "stumps"} {
			r, err := classify.CrossValidate(samples, classify.Battery[model], folds, boot, seed)
			if err != nil {
				cells = append(cells, "—: "+err.Error())
				continue
			}
			cells = append(cells, fmt.Sprintf("%.3f [%.3f, %.3f]", r.AUC, r.Lo, r.Hi))
		}
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	browse := classify.Synthesize(classify.SynthBrowse, 400, seed)
	row("oracle: synthetic browse vs synthetic browse (same model)", browse[:200], browse[200:])
	row("oracle: synthetic browse vs synthetic tunnel", browse[:200], classify.Synthesize(classify.SynthTunnel, 200, seed+1))
	arms := map[string][]*trace.Trace{}
	for _, a := range []string{ArmV3, ArmV4, ArmTrm, ArmH3, ArmTrmH3P, ArmV3H3P, ArmHySal} {
		arms[a] = load(t, filepath.Join(out, a))
	}
	for _, a := range []string{ArmV3, ArmV4, ArmTrm, ArmTrmH3P, ArmV3H3P, ArmHySal} {
		if len(arms[a]) > 0 && len(arms[ArmH3]) > 0 {
			row(a+" vs "+ArmH3, arms[a], arms[ArmH3])
		}
	}
	for _, a := range []string{ArmV4, ArmTrm} {
		if len(arms[a]) > 0 && len(arms[ArmV3]) > 0 {
			row(a+" vs "+ArmV3, arms[a], arms[ArmV3])
		}
	}
	const unshaped = ArmTrm + "-unshaped"
	if files, _ := filepath.Glob(filepath.Join(out, unshaped, "*.jsonl")); len(files) > 0 {
		arms[unshaped] = load(t, filepath.Join(out, unshaped))
	}
	for _, a := range []string{unshaped} {
		if len(arms[a]) > 0 && len(arms[ArmH3]) > 0 {
			row(a+" vs "+ArmH3, arms[a], arms[ArmH3])
		}
		if len(arms[a]) > 0 && len(arms[ArmTrm]) > 0 {
			row(ArmTrm+" vs "+a, arms[ArmTrm], arms[a])
		}
	}
	if len(arms[ArmTrm]) > 0 && len(arms[ArmHySal]) > 0 {
		row(ArmTrm+" vs "+ArmHySal, arms[ArmTrm], arms[ArmHySal])
	}
	t.Log("\n" + b.String())
	if err := os.WriteFile(filepath.Join(out, "classcell.md"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// nestedWindow is the detector's input: the first nestedK records after a burst start (a record after at least
// nestedGap of silence, or the trace's first), each as its signed size (+ up, − down) and log1p of the gap before
// it in milliseconds. Xue et al. (USENIX Security 2024) flag a proxy flow by windows shaped like an encapsulated TLS
// handshake (an up record, a multi-record down answer one RTT later, an up record, then the request); a page load
// through the tunnel on a fresh inner connection starts with one, a page load over plain HTTP/3 does not.
const (
	nestedK   = 12
	nestedGap = 150 * time.Millisecond
)

func nestedWindows(t *trace.Trace) [][]float64 {
	var out [][]float64
	recs := t.Records
	for i := range recs {
		if i > 0 && recs[i].T-recs[i-1].T < nestedGap {
			continue
		}
		if i+nestedK > len(recs) {
			break
		}
		x := make([]float64, 0, 2*nestedK)
		for j := i; j < i+nestedK; j++ {
			size := float64(recs[j].Size)
			if recs[j].Dir != trace.Up {
				size = -size
			}
			gap := 0.0
			if j > i {
				gap = math.Log1p(float64(recs[j].T-recs[j-1].T) / float64(time.Millisecond))
			}
			x = append(x, size, gap)
		}
		out = append(out, x)
	}
	return out
}

// TestNested scores burst-start windows (nestedWindows) of each "-nested" Solomon arm against the plain HTTP/3
// arm, nested and not, with the battery: per window (folds may split a trace's windows), and per trace (its
// windows averaged into one vector, so folds never split a trace).
func TestNested(t *testing.T) {
	out := os.Getenv("CLASSCELL_OUT")
	if out == "" {
		t.Skip("set CLASSCELL_OUT")
	}
	const folds, boot, seed = 5, 500, 20261207
	var b strings.Builder
	b.WriteString("| comparison | windows (pos / neg) | window logistic AUC | window stumps AUC | traces (pos / neg) | trace-mean logistic AUC | trace-mean stumps AUC |\n|---|---|---|---|---|---|---|\n")
	windows := func(trs []*trace.Trace) (w, mean [][]float64) {
		for _, tr := range trs {
			ws := nestedWindows(tr)
			if len(ws) == 0 {
				continue
			}
			w = append(w, ws...)
			m := make([]float64, len(ws[0]))
			for _, x := range ws {
				for k := range x {
					m[k] += x[k] / float64(len(ws))
				}
			}
			mean = append(mean, m)
		}
		return
	}
	score := func(pos, neg [][]float64) []string {
		var samples []classify.Sample
		for _, x := range pos {
			samples = append(samples, classify.Sample{X: x, Y: 1})
		}
		for _, x := range neg {
			samples = append(samples, classify.Sample{X: x, Y: 0})
		}
		var cells []string
		for _, model := range []string{"logistic", "stumps"} {
			r, err := classify.CrossValidate(samples, classify.Battery[model], folds, boot, seed)
			if err != nil {
				cells = append(cells, "—: "+err.Error())
				continue
			}
			cells = append(cells, fmt.Sprintf("%.3f [%.3f, %.3f]", r.AUC, r.Lo, r.Hi))
		}
		return cells
	}
	arms := map[string][]*trace.Trace{}
	names := []string{ArmV3 + "-nested", ArmTrm + "-nested", ArmV3, ArmTrm, ArmH3 + "-nested", ArmH3, ArmTrm + "-unshaped", ArmHySal}
	for _, a := range names {
		arms[a] = load(t, filepath.Join(out, a))
	}
	for _, pair := range [][2]string{
		{ArmV3 + "-nested", ArmH3 + "-nested"}, {ArmTrm + "-nested", ArmH3 + "-nested"},
		{ArmV3 + "-nested", ArmH3}, {ArmTrm + "-nested", ArmH3},
		{ArmV3, ArmH3}, {ArmTrm, ArmH3}, // controls: one inner connection per trace
		// The shaping A/B against the rival: where whole-trace CUMUL saturates, the window scores still rank.
		{ArmTrm + "-unshaped", ArmH3}, {ArmHySal, ArmH3},
	} {
		if len(arms[pair[0]]) == 0 || len(arms[pair[1]]) == 0 {
			continue
		}
		pw, pm := windows(arms[pair[0]])
		nw, nm := windows(arms[pair[1]])
		cells := []string{pair[0] + " vs " + pair[1], fmt.Sprintf("%d / %d", len(pw), len(nw))}
		cells = append(cells, score(pw, nw)...)
		cells = append(cells, fmt.Sprintf("%d / %d", len(pm), len(nm)))
		cells = append(cells, score(pm, nm)...)
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	t.Log("\n" + b.String())
	if err := os.WriteFile(filepath.Join(out, "nested.md"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// idleFeatures summarises a trace's idle rhythm: the gaps of at least idleGapMin between consecutive records
// (either direction), binned at the keepalive cadences that matter (Chromium 15 s, Hysteria 2 10 s, WireGuard 25 s,
// the idle keepers' 18–26 s); their count, median and the up share of the records that end them; the mean size of
// those records; and the carrier handshakes after the first one (QUIC long-header records after a gap, up and down),
// which is where hibernation's reconnects and 0-RTT show.
const idleGapMin = time.Second

var idleBins = []time.Duration{3 * time.Second, 6 * time.Second, 9 * time.Second, 11 * time.Second, 14 * time.Second,
	16 * time.Second, 19 * time.Second, 23 * time.Second, 27 * time.Second, 35 * time.Second, 50 * time.Second}

func idleFeatures(tr *trace.Trace) []float64 {
	recs := tr.Records
	hist := make([]float64, len(idleBins)+1)
	var gaps []float64
	var upEnd, sizeEnd, longUp, longDown float64
	for i := 1; i < len(recs); i++ {
		g := recs[i].T - recs[i-1].T
		if g < idleGapMin {
			continue
		}
		gaps = append(gaps, g.Seconds())
		k := 0
		for k < len(idleBins) && g >= idleBins[k] {
			k++
		}
		hist[k]++
		if recs[i].Dir == trace.Up {
			upEnd++
		}
		sizeEnd += float64(recs[i].Size)
		// A handshake after an idle gap: the next 6 records' long headers.
		for j := i; j < i+6 && j < len(recs); j++ {
			if recs[j].Class == trace.ClassQUICLong {
				if recs[j].Dir == trace.Up {
					longUp++
				} else {
					longDown++
				}
			}
		}
	}
	n := float64(len(gaps))
	x := []float64{n}
	for _, h := range hist {
		x = append(x, h/max(n, 1))
	}
	med := 0.0
	if len(gaps) > 0 {
		slices.Sort(gaps)
		med = gaps[len(gaps)/2]
	}
	return append(x, med, upEnd/max(n, 1), sizeEnd/max(n, 1), longUp, longDown)
}

// onsetWindows are the first nestedK records after a silence of at least 5 s: how an activity burst starts after
// idle (a redial with 0-RTT, or traffic on a kept carrier).
func onsetWindows(tr *trace.Trace) [][]float64 {
	recs := tr.Records
	var out [][]float64
	for i := 1; i+nestedK <= len(recs); i++ {
		if recs[i].T-recs[i-1].T < 5*time.Second {
			continue
		}
		x := make([]float64, 0, 3*nestedK)
		for j := i; j < i+nestedK; j++ {
			sz := float64(recs[j].Size)
			if recs[j].Dir == trace.Down {
				sz = -sz
			}
			long := 0.0
			if recs[j].Class == trace.ClassQUICLong {
				long = 1
			}
			gap := 0.0
			if j > i {
				gap = math.Log1p(float64(recs[j].T-recs[j-1].T) / float64(time.Millisecond))
			}
			x = append(x, sz, gap, long)
		}
		out = append(out, x)
	}
	return out
}

// TestIdle scores the idle arms (CLASSCELL_IDLE_ARMS, comma-separated; the first is the browser-like baseline):
// every other arm against the baseline, and the pairs in CLASSCELL_IDLE_PAIRS ("a:b,c:d"), on the idle-rhythm
// features (per trace) and on the burst-onset windows (per window), retrained per pair: L2 logistic and AdaBoost
// stumps, stratified 5-fold out-of-fold AUC, 500 bootstrap resamples. Writes idle.md.
func TestIdle(t *testing.T) {
	out := os.Getenv("CLASSCELL_OUT")
	names := strings.Split(os.Getenv("CLASSCELL_IDLE_ARMS"), ",")
	if out == "" || len(names) < 2 {
		t.Skip("set CLASSCELL_OUT and CLASSCELL_IDLE_ARMS")
	}
	const folds, boot, seed = 5, 500, 20261208
	arms := map[string][]*trace.Trace{}
	for _, a := range names {
		arms[a] = load(t, filepath.Join(out, a))
	}
	score := func(pos, neg [][]float64) []string {
		var samples []classify.Sample
		for _, x := range pos {
			samples = append(samples, classify.Sample{X: x, Y: 1})
		}
		for _, x := range neg {
			samples = append(samples, classify.Sample{X: x, Y: 0})
		}
		var cells []string
		for _, model := range []string{"logistic", "stumps"} {
			r, err := classify.CrossValidate(samples, classify.Battery[model], folds, boot, seed)
			if err != nil {
				cells = append(cells, "—")
				continue
			}
			cells = append(cells, fmt.Sprintf("%.3f [%.3f, %.3f]", r.AUC, r.Lo, r.Hi))
		}
		return cells
	}
	feats := func(trs []*trace.Trace) (f, w [][]float64) {
		for _, tr := range trs {
			f = append(f, idleFeatures(tr))
			w = append(w, onsetWindows(tr)...)
		}
		return
	}
	var b strings.Builder
	b.WriteString("| comparison | traces | idle-rhythm logistic | idle-rhythm stumps | onset windows | onset logistic | onset stumps |\n|---|---|---|---|---|---|---|\n")
	pairs := [][2]string{}
	for _, a := range names[1:] {
		pairs = append(pairs, [2]string{a, names[0]})
	}
	for _, p := range strings.Split(os.Getenv("CLASSCELL_IDLE_PAIRS"), ",") {
		if a, c, ok := strings.Cut(p, ":"); ok {
			pairs = append(pairs, [2]string{a, c})
		}
	}
	for _, p := range pairs {
		if len(arms[p[0]]) == 0 || len(arms[p[1]]) == 0 {
			continue
		}
		pf, pw := feats(arms[p[0]])
		nf, nw := feats(arms[p[1]])
		cells := []string{p[0] + " vs " + p[1], fmt.Sprintf("%d / %d", len(pf), len(nf))}
		cells = append(cells, score(pf, nf)...)
		cells = append(cells, fmt.Sprintf("%d / %d", len(pw), len(nw)))
		cells = append(cells, score(pw, nw)...)
		fmt.Fprintf(&b, "| %s |\n", strings.Join(cells, " | "))
	}
	// Per arm (medians): wake events per hour of idle (client sends at least 1 s after the previous client send,
	// counted inside the idle periods: records after the first 1 s gap of each period), idle records per minute,
	// handshakes after idle (long-header client records following a ≥ 5 s silence) per trace.
	b.WriteString("\n| arm | traces | client wakes / idle hour | idle records / min | client long-header records after a ≥ 5 s silence |\n|---|---|---|---|---|\n")
	for _, a := range names {
		var wakes, rate, hs []float64
		for _, tr := range arms[a] {
			recs := tr.Records
			var idle time.Duration
			var nIdle, nWake float64
			var lastUp time.Duration = -1
			inIdle := false
			var long float64
			for i := 1; i < len(recs); i++ {
				g := recs[i].T - recs[i-1].T
				if g >= 5*time.Second {
					for j := i; j < i+6 && j < len(recs); j++ {
						if recs[j].Dir == trace.Up && recs[j].Class == trace.ClassQUICLong {
							long++
						}
					}
				}
				if g >= idleGapMin {
					inIdle = true
				} else if g < 50*time.Millisecond && recs[i].Size > 300 {
					inIdle = false // activity resumed
				}
				if inIdle {
					idle += g
					nIdle++
					if recs[i].Dir == trace.Up {
						if lastUp < 0 || recs[i].T-lastUp >= time.Second {
							nWake++
						}
					}
				}
				if recs[i].Dir == trace.Up {
					lastUp = recs[i].T
				}
			}
			if idle > 0 {
				wakes = append(wakes, nWake/idle.Hours())
				rate = append(rate, nIdle/idle.Minutes())
			}
			hs = append(hs, long)
		}
		med := func(v []float64) float64 {
			if len(v) == 0 {
				return math.NaN()
			}
			slices.Sort(v)
			return v[len(v)/2]
		}
		fmt.Fprintf(&b, "| %s | %d | %.0f | %.2f | %.1f |\n", a, len(arms[a]), med(wakes), med(rate), med(hs))
	}
	t.Log("\n" + b.String())
	if err := os.WriteFile(filepath.Join(out, "idle.md"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
