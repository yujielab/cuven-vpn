//go:build fieldlab && advlab

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	solomonwg "github.com/yujielab/cuven-vpn/core/wg"
)

// dualRelay is one cuven-wg-relay process-in-test started from the installer's own flag line, with Solomon's
// WireGuard upstream and a Rome users file.
type dualRelay struct {
	addr  string // host:port, the same number for UDP (HTTP/3) and TCP (HTTP/2 and the decoy)
	setup *fieldlab.WGSetup
	link  rome.Link // a Rome user's link (empty without Rome)
	roots *x509.CertPool
}

// installerArgs is the flag line cuven-install.sh writes for a new domain install with --rome and its defaults
// (scripts/vps/test/run.sh, 2026-12-07; TCP termination, 0-RTT and flow duplication on by default), with the test's
// substitutions: -listen on loopback, the WireGuard upstream's port, -tls-cert/-tls-key in place of -acme-domain (no
// ACME here), no enrollment socket (no helper here), files in a temporary directory, and the lab-only
// -rome-lab-allow-private so Rome may reach the test's loopback echo.
func installerArgs(dir, listen string, wgPort uint16, rome bool) []string {
	args := []string{"-https3", "-listen", listen, "-upstream", "127.0.0.1:" + strconv.Itoa(int(wgPort)),
		"-tcp-decoy=true", "-key-file", filepath.Join(dir, "relay-keys"),
		"-max-peers", "512", "-max-peers-per-ip", "16", "-max-sessions-per-key", "4",
		"-tls-cert", filepath.Join(dir, "cert.pem"), "-tls-key", filepath.Join(dir, "key.pem"),
		"-decoy-site-seed", filepath.Join(dir, "site-seed"),
		"-tcp-termination", "-early-data", "-flow-duplication"}
	if rome {
		args = append(args, "-rome-users", filepath.Join(dir, "rome-users"), "-rome-0rtt", "-rome-lab-allow-private")
		// The page emulation's extra relay flags (rome_pageload_lab_test.go), e.g. another session's -rome-* switch.
		args = append(args, strings.Fields(os.Getenv("CUVEN_ROME_RELAY_ARGS"))...)
	}
	return args
}

func startDualRelay(t *testing.T, withRome bool) *dualRelay {
	t.Helper()
	setup, err := fieldlab.NewWGSetup()
	if err != nil {
		t.Fatal(err)
	}
	wgSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	setup.WGPort = uint16(wgSock.LocalAddr().(*net.UDPAddr).Port)
	wgSock.Close()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	served := make(chan error, 1)
	go func() { served <- fieldlab.ServeWireGuard(ctx, setup, false, func() { close(ready) }) }()
	t.Cleanup(func() { cancel(); <-served })
	select {
	case <-ready:
	case err := <-served:
		t.Fatalf("the WireGuard server did not start: %v", err)
	}

	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("cert.pem", setup.CertPEM)
	write("key.pem", setup.KeyPEM)
	write("relay-keys", setup.RelayKey+"\n")
	block, _ := pem.Decode([]byte(setup.CertPEM))
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	// One free port number for UDP and TCP, as -listen takes it.
	var addr string
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp4", u.LocalAddr().String())
		if err == nil {
			addr = u.LocalAddr().String()
			l.Close()
			u.Close()
			break
		}
		u.Close()
	}
	port, _ := strconv.Atoi(addr[strings.LastIndexByte(addr, ':')+1:])
	r := &dualRelay{addr: addr, setup: setup, roots: roots}
	if withRome {
		l := rome.Link{Name: "dual", Hosts: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: uint16(port),
			SNI: setup.ServerName, Carriers: rome.CarrierQUIC | rome.CarrierTCP}
		sum := sha256.Sum256(leaf.Raw)
		l.Pin = sum[:]
		if _, err := rand.Read(l.KeyID[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := rand.Read(l.Seed[:]); err != nil {
			t.Fatal(err)
		}
		write("rome-users", base64.RawURLEncoding.EncodeToString(l.KeyID[:])+" "+
			base64.RawURLEncoding.EncodeToString(l.PrivateKey().Public().(ed25519.PublicKey))+" # dual\n")
		r.link = l
	}
	opts, err := parseFlags(installerArgs(dir, addr, setup.WGPort, withRome), io.Discard)
	if err != nil {
		t.Fatalf("the installer's flags: %v", err)
	}
	rctx, rcancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(rctx, opts) }()
	t.Cleanup(func() {
		rcancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the relay did not stop")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp4", addr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the relay stopped: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the relay's TCP port never opened")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return r
}

// echoTCP serves an echo on loopback, Rome's destination.
func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// solomonTraffic opens Solomon's client core on one carrier against the relay and pulls n bytes from the WireGuard
// server's bulk service through the tunnel.
func solomonTraffic(ctx context.Context, r *dualRelay, carrier solomonwg.Carrier, n int) error {
	s := *r.setup
	s.Endpoint = r.addr
	stack, closeClient, err := fieldlab.SolomonClient(ctx, &s, fieldlab.SolomonOptions{Carriers: []solomonwg.Carrier{carrier}})
	if err != nil {
		return fmt.Errorf("Solomon open: %w", err)
	}
	defer closeClient()
	conn, err := stack.Dial(ctx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
	if err != nil {
		return fmt.Errorf("Solomon dial through the tunnel: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	conn.Write([]byte{0})
	if _, err := io.ReadAtLeast(conn, make([]byte, n), n); err != nil {
		return fmt.Errorf("Solomon data: %w", err)
	}
	return nil
}

// romeTraffic opens a Rome session on one carrier and echoes n random bytes through a TCP flow.
func romeTraffic(ctx context.Context, r *dualRelay, carrier romeclient.CarrierKind, echo string, n int) error {
	s := romeclient.New(romeclient.Config{Link: r.link, Order: []romeclient.CarrierKind{carrier}})
	defer s.Close()
	if err := s.Start(ctx); err != nil {
		return fmt.Errorf("Rome %v start: %w", carrier, err)
	}
	conn, err := s.OpenTCP(ctx, echo)
	if err != nil {
		return fmt.Errorf("Rome %v flow: %w", carrier, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	data := make([]byte, n)
	rand.Read(data)
	go conn.Write(data)
	got := make([]byte, n)
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("Rome %v echo: %w", carrier, err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("Rome %v echo: different bytes", carrier)
	}
	if c := s.Stats().Carrier; c != carrier {
		return fmt.Errorf("Rome asked for %v ran on %v", carrier, c)
	}
	return nil
}

// TestDualProtocolRelay (the owner's one-install, one-QR feature): one relay started from the installer's flag line
// with --rome serves Solomon (its HTTPS/3 carrier and its TCP carrier) and Rome (carrier Q on HTTP/3, carrier T on
// HTTP/2) on the one port number, all four at the same time: a Solomon client on each carrier pulls 4 MiB through
// WireGuard while a Rome session on each carrier echoes 1 MiB.
func TestDualProtocolRelay(t *testing.T) {
	r := startDualRelay(t, true)
	echo := echoTCP(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	wg.Go(func() { errs <- solomonTraffic(ctx, r, solomonwg.CarrierHTTPS3, 4<<20) })
	wg.Go(func() { errs <- solomonTraffic(ctx, r, solomonwg.CarrierTCP, 4<<20) })
	wg.Go(func() { errs <- romeTraffic(ctx, r, romeclient.CarrierQ, echo, 1<<20) })
	wg.Go(func() { errs <- romeTraffic(ctx, r, romeclient.CarrierT, echo, 1<<20) })
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}

// probeAnswers is what an unauthenticated visitor sees: GET / over HTTP/2 and HTTP/3, and an extended CONNECT with
// :protocol rome and a junk Authorization over HTTP/3 (what a prober guessing Rome sends), each as status and the
// sorted header names, Date left out.
func probeAnswers(t *testing.T, r *dualRelay) []string {
	t.Helper()
	tlsConf := &tls.Config{ServerName: r.setup.ServerName, RootCAs: r.roots, MinVersion: tls.VersionTLS13}
	shape := func(rsp *http.Response) string {
		var names []string
		for k := range rsp.Header {
			if k != "Date" {
				names = append(names, k)
			}
		}
		slices.Sort(names)
		return fmt.Sprintf("%d %s", rsp.StatusCode, strings.Join(names, ","))
	}
	var out []string
	h2 := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConf.Clone(), ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
	rsp, err := h2.Get("https://" + r.addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, rsp.Body)
	rsp.Body.Close()
	out = append(out, "h2 GET / "+rsp.Proto+" "+shape(rsp))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	h3conf := tlsConf.Clone()
	h3conf.NextProtos = []string{http3.NextProtoH3}
	conn, err := quic.DialAddr(ctx, r.addr, h3conf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	<-client.ReceivedSettings()
	for _, req := range []*http.Request{
		{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: r.setup.ServerName, Path: "/"}, Header: http.Header{}},
		{Method: http.MethodConnect, Proto: "rome", URL: &url.URL{Scheme: "https", Host: r.setup.ServerName + ":443", Path: "/"},
			Header: http.Header{"Authorization": {"Rome junk"}}},
	} {
		str, err := client.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := str.SendRequestHeader(req); err != nil {
			t.Fatal(err)
		}
		rsp, err := str.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		str.CancelRead(0)
		str.Close()
		out = append(out, "h3 "+req.Method+" "+req.Proto+" "+shape(rsp))
	}
	return out
}

// TestDualProtocolProbesUnchanged: turning Rome on changes nothing an unauthenticated visitor sees on either port:
// the decoy's answers over HTTP/2 and HTTP/3, and the answer to a guessed Rome CONNECT, are the same (status and
// header names) as on the same install without --rome.
func TestDualProtocolProbesUnchanged(t *testing.T) {
	off := probeAnswers(t, startDualRelay(t, false))
	on := probeAnswers(t, startDualRelay(t, true))
	t.Logf("without Rome: %q\nwith Rome:    %q", off, on)
	if !slices.Equal(off, on) {
		t.Fatalf("visitors see a difference with Rome on:\n off %q\n on  %q", off, on)
	}
}
