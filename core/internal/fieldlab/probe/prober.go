//go:build fieldlab && advlab

package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
)

// Dialer opens the prober's connections; the cell supplies one bound to the censor's vantage (a lab namespace).
type Dialer func(ctx context.Context, network, address string) (net.Conn, error)

// ConformanceProber is the lab conformance prober, modelled on published GFW probing of other protocols (rules.go:
// replays and random probes of Shadowsocks and Tor servers; no published GFW probe sequence exists for TLS or QUIC
// servers). It replays the flow's first flight, sends a simplified byte-changed replay (one random byte) and random
// bytes of the same length, and checks that the server behaves as an ordinary server of the protocol the first
// flight claims:
//
//   - TLS: a replayed ClientHello gets a TLS record back; a fresh TLS handshake with the flow's SNI completes; an
//     HTTP/1.1 request inside it gets an HTTP response.
//   - HTTP: a replayed request gets an HTTP response.
//   - QUIC: an HTTP/3 request with the flow's SNI gets a response (the replayed Initial's answer is recorded but not
//     judged: measured, TestQUICReplayConditions, stock quic-go and the relay both stay silent while the client's
//     connection is open, and answer alike once it has closed).
//   - Other TCP: the server's reaction to the identical replay, to the byte-changed replay and to random bytes must
//     be the same (a Shadowsocks-style server reacts to them differently, Alice et al.).
//
// Any failed check blocks the server endpoint.
type ConformanceProber struct {
	Dial Dialer
	// Wait bounds each probe's wait for an answer (default 2 s).
	Wait time.Duration
	// ListenPacket opens the UDP socket of the HTTP/3 check (default: any local port in this namespace).
	ListenPacket func() (net.PacketConn, error)
	// Seed makes the random probes repeatable.
	Seed uint64
}

// Probe implements Prober.
func (p *ConformanceProber) Probe(ctx context.Context, server netip.AddrPort, first FirstFlight,
	exempt func(netip.AddrPort)) (bool, string) {
	addr := server.String()
	rng := rand.New(rand.NewPCG(p.Seed, uint64(len(first.Raw))))
	switch first.Kind {
	case TLS:
		if r := p.react(ctx, "tcp", addr, first.Raw, exempt); !isTLSRecord(r.data) {
			return true, "a replayed ClientHello got " + r.String()
		}
		if err := p.tlsGET(ctx, addr, first.SNI, exempt); err != nil {
			return true, "TLS with the flow's name: " + err.Error()
		}
		return false, "behaves as a TLS server"
	case HTTP:
		if r := p.react(ctx, "tcp", addr, first.Raw, exempt); !bytes.HasPrefix(r.data, []byte("HTTP/1.")) {
			return true, "a replayed request got " + r.String()
		}
		return false, "behaves as an HTTP server"
	case QUIC:
		// The replay is recorded, not decisive. Measured (TestQUICReplayConditions, each condition on fresh
		// servers): while the client's connection is open, stock quic-go and the relay both stay silent on the
		// replayed flight; after it closes (3 s) or on a server that never saw it, both answer the first datagram
		// with an Initial ACK and the whole flight with a full handshake. Judging on silence would block every QUIC
		// site whose client is still connected; the relay answers as stock quic-go in every condition.
		r := p.react(ctx, "udp", addr, first.Raw, exempt)
		if err := p.h3GET(ctx, addr, first.SNI, exempt); err != nil {
			return true, "HTTP/3 with the flow's name: " + err.Error() + " (replayed Initial: " + r.String() + ")"
		}
		return false, "behaves as an HTTP/3 server (replayed Initial: " + r.String() + ")"
	case OtherTCP:
		replay := p.react(ctx, "tcp", addr, first.Raw, exempt)
		changed := bytes.Clone(first.Raw)
		changed[rng.IntN(len(changed))] ^= 0xff
		mutated := p.react(ctx, "tcp", addr, changed, exempt)
		random := make([]byte, len(first.Raw))
		for i := range random {
			random[i] = byte(rng.Uint32())
		}
		noise := p.react(ctx, "tcp", addr, random, exempt)
		if replay.class() != noise.class() || mutated.class() != noise.class() {
			return true, fmt.Sprintf("replay %s, changed replay %s, random %s", replay, mutated, noise)
		}
		return false, "reacts alike to replays and random bytes"
	}
	return false, "not probed (" + first.Kind.String() + ")"
}

// reaction is how a server answered one probe.
type reaction struct {
	data []byte // what it sent (up to 4 KiB)
	end  string // "timeout", "eof", "reset" or "error"
	n    int
}

func (r reaction) String() string {
	if len(r.data) > 0 {
		return fmt.Sprintf("%d bytes (%x…), then %s", r.n, r.data[:min(len(r.data), 6)], r.end)
	}
	return r.end
}

// class is what a prober compares between probes: whether data came back, and how the connection ended.
func (r reaction) class() string { return fmt.Sprintf("data=%t %s", r.n > 0, r.end) }

func (p *ConformanceProber) wait() time.Duration {
	if p.Wait > 0 {
		return p.Wait
	}
	return 2 * time.Second
}

func (p *ConformanceProber) dial(ctx context.Context, network, addr string, exempt func(netip.AddrPort)) (net.Conn, error) {
	dial := p.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, p.wait())
	defer cancel()
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if local, err := netip.ParseAddrPort(conn.LocalAddr().String()); err == nil && exempt != nil {
		exempt(local)
	}
	return conn, nil
}

// react sends payload on a new connection and records the answer within the wait.
func (p *ConformanceProber) react(ctx context.Context, network, addr string, payload []byte,
	exempt func(netip.AddrPort)) reaction {
	conn, err := p.dial(ctx, network, addr, exempt)
	if err != nil {
		return reaction{end: endOf(err)}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(p.wait()))
	if _, err := conn.Write(payload); err != nil {
		return reaction{end: endOf(err)}
	}
	var r reaction
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		r.n += n
		if len(r.data) < 4096 {
			r.data = append(r.data, buf[:min(n, 4096-len(r.data))]...)
		}
		if network == "udp" && n > 0 {
			r.end = "datagram"
			return r
		}
		if err != nil {
			r.end = endOf(err)
			return r
		}
	}
}

func endOf(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case strings.Contains(err.Error(), "reset"):
		return "reset"
	case strings.Contains(err.Error(), "refused"):
		return "refused"
	}
	return "error"
}

func isTLSRecord(b []byte) bool { return len(b) >= 3 && (b[0] == 0x15 || b[0] == 0x16) && b[1] == 3 }

// tlsGET runs a TLS handshake with sni (any certificate: a censor does not need to trust it) and one HTTP/1.1 GET.
func (p *ConformanceProber) tlsGET(ctx context.Context, addr, sni string, exempt func(netip.AddrPort)) error {
	raw, err := p.dial(ctx, "tcp", addr, exempt)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * p.wait()))
	conn := tls.Client(raw, &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	host := sni
	if host == "" {
		host = addr
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", host)
	head := make([]byte, 8)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("no HTTP response: %w", err)
	}
	if !bytes.HasPrefix(head, []byte("HTTP/1.")) {
		return fmt.Errorf("answered %q", head)
	}
	return nil
}

// h3GET runs one HTTP/3 GET with sni, from a UDP socket the censor exempts before the first Initial.
func (p *ConformanceProber) h3GET(ctx context.Context, addr, sni string, exempt func(netip.AddrPort)) error {
	listen := p.ListenPacket
	if listen == nil {
		listen = func() (net.PacketConn, error) { return net.ListenPacket("udp", ":0") }
	}
	pc, err := listen()
	if err != nil {
		return err
	}
	defer pc.Close()
	if local, err := netip.ParseAddrPort(pc.LocalAddr().String()); err == nil && exempt != nil {
		exempt(local)
	}
	remote, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return quic.DialEarly(ctx, pc, remote, tlsCfg, cfg)
		},
	}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 2 * p.wait()}
	host := sni
	if host == "" {
		host = addr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	response.Body.Close()
	return nil
}

// ReferenceProber is an upper-bound censor: it runs advlab's probe suite (TCP probes for TCP flows, QUIC probes for
// QUIC flows) against the server and against a reference server of the same kind with the flow's SNI, and blocks
// on any difference. A real censor has no reference of the very site; this measures what a perfect one could tell.
// Its probes dial on their own, so the censor must exempt the prober by its source address (Rules' cell sets that
// up), not through exempt.
type ReferenceProber struct {
	// References maps a first-flight kind to the reference server for it.
	References map[Kind]advprobe.Target
	// Ignore lists differences (probe and field, as Diff prints them, by prefix) not counted.
	Ignore []string
}

// Probe implements Prober.
func (p *ReferenceProber) Probe(ctx context.Context, server netip.AddrPort, first FirstFlight,
	_ func(netip.AddrPort)) (bool, string) {
	reference, ok := p.References[first.Kind]
	if !ok {
		return false, "no reference for " + first.Kind.String()
	}
	target := advprobe.Target{TCP: server.String(), UDP: server.String(), ServerName: first.SNI, Timeout: reference.Timeout}
	reference.ServerName = first.SNI
	suite := kindSuite(first.Kind)
	var counted []string
	for _, d := range advprobe.Diff(advprobe.Run(ctx, target, suite), advprobe.Run(ctx, reference, suite)) {
		if !ignored(d, p.Ignore) {
			counted = append(counted, d)
		}
	}
	if len(counted) > 0 {
		return true, fmt.Sprintf("%d differences from the reference, first: %s", len(counted), counted[0])
	}
	return false, "matches the reference"
}

func ignored(d string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(d, p) {
			return true
		}
	}
	return false
}

// kindSuite is the part of advlab's suite that probes the flow's transport.
func kindSuite(kind Kind) []advprobe.Probe {
	var out []advprobe.Probe
	for _, pr := range advprobe.Suite() {
		quic := strings.HasPrefix(pr.Name, "quic.") || strings.HasPrefix(pr.Name, "h3.")
		if quic == (kind == QUIC) {
			out = append(out, pr)
		}
	}
	return out
}
