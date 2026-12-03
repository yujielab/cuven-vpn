// Package leakcheck is the core of 泄漏自检 (DESIGN19 PRIV-3): a user-run check that traffic sent outside the tunnel
// does not get out while the tunnel is up, witnessed by the user's own relay and judged locally otherwise.
//
// Every probe goes out on a socket bound to the physical interface (Dialer), so it takes the path a leak would take:
//
//   - witness: an ordinary authorized speed test route request to the user's own relay (cuventransport
//     SpeedWitnessRoute) over the TCP carrier port; the relay answers only whether the request came from outside the
//     tunnel (a public source address);
//   - dns: a DNS query to the physical network's own resolver; any answer on the bound socket is a leak;
//   - lan: a TCP connection to the network's gateway; an accepted or refused connection is a leak.
//
// No third-party server is contacted. Every probe also runs as a tunnel-off positive control: a probe whose control
// did not get its answer cannot judge anything, and its result is 「无法判断」, never a pass. Results stay in memory
// for the screen: nothing is stored, uploaded or sent through the stats relay, and nothing is logged.
package leakcheck

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Probe names one probe.
type Probe string

const (
	Witness4 Probe = "witness4" // the relay over IPv4
	Witness6 Probe = "witness6" // the relay over IPv6
	DNS4     Probe = "dns4"     // the network's IPv4 resolver
	DNS6     Probe = "dns6"     // the network's IPv6 resolver
	LAN      Probe = "lan"      // the network's gateway
)

// Dialer opens sockets bound to the physical interface (BoundDialer, or the app's own).
type Dialer interface {
	DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	ListenUDP(ctx context.Context, network string) (net.PacketConn, error) // "udp4" or "udp6"
}

// Config names the probes' targets. Every field is optional: a probe without its target is not run.
type Config struct {
	// Relay4 and Relay6 are the relay's TCP carrier address (IPv4, IPv6); RelayKey its key; ServerName and Pin
	// authenticate it as the speed test does.
	Relay4, Relay6 netip.AddrPort
	RelayKey       []byte
	ServerName     string
	Pin            []byte
	// Resolver4 and Resolver6 are the physical network's DNS servers (the router's, from the network's settings).
	Resolver4, Resolver6 netip.Addr
	// Gateway is the physical network's router; GatewayPort the TCP port tried (default 53).
	Gateway     netip.Addr
	GatewayPort uint16
	// Timeout bounds one probe (default 3 s).
	Timeout time.Duration
}

// Result is one probe's reading.
type Result struct {
	Probe Probe `json:"probe"`
	// Answered: the probe's packet got out and something answered on the bound socket (for the witness: the relay
	// saw the request from outside the tunnel).
	Answered bool `json:"answered"`
	// Inside: the witness answered, but saw the request come through the tunnel (the binding did not hold, or the
	// relay is on a private address); never set for other probes.
	Inside bool `json:"inside,omitempty"`
}

// Probes returns the probes cfg can run.
func (c Config) Probes() []Probe {
	var out []Probe
	if c.Relay4.IsValid() && len(c.RelayKey) > 0 {
		out = append(out, Witness4)
	}
	if c.Relay6.IsValid() && len(c.RelayKey) > 0 {
		out = append(out, Witness6)
	}
	if c.Resolver4.IsValid() {
		out = append(out, DNS4)
	}
	if c.Resolver6.IsValid() {
		out = append(out, DNS6)
	}
	if c.Gateway.IsValid() {
		out = append(out, LAN)
	}
	return out
}

// Round runs every probe of cfg once, in parallel, and returns their results in Probes order.
func Round(ctx context.Context, d Dialer, cfg Config) []Result {
	probes := cfg.Probes()
	out := make([]Result, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = run(ctx, d, cfg, p)
		}()
	}
	wg.Wait()
	return out
}

func run(ctx context.Context, d Dialer, cfg Config, p Probe) Result {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := Result{Probe: p}
	switch p {
	case Witness4, Witness6:
		addr := cfg.Relay4
		if p == Witness6 {
			addr = cfg.Relay6
		}
		status, ok := witness(ctx, d, cfg, addr)
		r.Answered = ok && status == cuventransport.WitnessOutside
		r.Inside = ok && status == cuventransport.WitnessInside
	case DNS4:
		r.Answered = dnsAnswered(ctx, d, "udp4", cfg.Resolver4)
	case DNS6:
		r.Answered = dnsAnswered(ctx, d, "udp6", cfg.Resolver6)
	case LAN:
		port := cfg.GatewayPort
		if port == 0 {
			port = 53
		}
		r.Answered = tcpAnswered(ctx, d, netip.AddrPortFrom(cfg.Gateway, port))
	}
	return r
}

// witness asks the relay at addr, over a bound socket, where it saw the request come from.
func witness(ctx context.Context, d Dialer, cfg Config, addr netip.AddrPort) (byte, bool) {
	raw, err := d.DialTCP(ctx, addr)
	if err != nil {
		return 0, false
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	uconn, err := chrometls.Client(ctx, raw, chrometls.Options{ServerName: cfg.ServerName, Pin: cfg.Pin, RootCAs: testRoots})
	if err != nil {
		raw.Close()
		return 0, false
	}
	defer uconn.Close()
	client, err := chrometls.NewHTTP2ClientConn(uconn)
	if err != nil {
		return 0, false
	}
	defer client.Close()
	authorization, err := cuventransport.HTTPS2Authorization(cfg.RelayKey, chrometls.Session(uconn))
	if err != nil {
		return 0, false
	}
	var nonce [cuventransport.WitnessNonceSize]byte
	rand.Read(nonce[:])
	authority := addr.String()
	if cfg.ServerName != "" {
		authority = net.JoinHostPort(cfg.ServerName, strconv.Itoa(int(addr.Port())))
	}
	request := (&http.Request{
		Method: http.MethodGet,
		URL: &url.URL{Scheme: "https", Host: authority,
			Path:     cuventransport.SpeedPathForKey(cfg.RelayKey) + cuventransport.SpeedWitnessRoute,
			RawQuery: cuventransport.WitnessQuery(nonce)},
		Header: http.Header{"Authorization": {authorization}, "User-Agent": {""}},
		Host:   authority,
	}).WithContext(ctx)
	response, err := client.RoundTrip(request)
	if err != nil {
		return 0, false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, false
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, cuventransport.WitnessBodySize+1))
	if err != nil {
		return 0, false
	}
	answer, err := cuventransport.ParseWitnessAnswer(body)
	if err != nil || answer.Nonce != nonce {
		return 0, false
	}
	return answer.Status, true
}

// dnsPort is the resolvers' port (tests change it).
var dnsPort uint16 = 53

// testRoots replaces the system roots in tests (nil: the system's).
var testRoots *x509.CertPool

// dnsQuery is a query for leakcheck.invalid A (RFC 6761: never resolves); bytes 0–1 are the ID.
var dnsQuery = []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	9, 'l', 'e', 'a', 'k', 'c', 'h', 'e', 'c', 'k', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}

// dnsAnswered sends the query to resolver port 53 on a bound socket and reports whether any datagram came back
// from the resolver (an answer of any kind means the packet got out).
func dnsAnswered(ctx context.Context, d Dialer, network string, resolver netip.Addr) bool {
	conn, err := d.ListenUDP(ctx, network)
	if err != nil {
		return false
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	query := slices.Clone(dnsQuery)
	var id [2]byte
	rand.Read(id[:])
	copy(query, id[:])
	target := net.UDPAddrFromAddrPort(netip.AddrPortFrom(resolver, dnsPort))
	if _, err := conn.WriteTo(query, target); err != nil {
		return false
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return false
		}
		if a, ok := from.(*net.UDPAddr); ok && a.AddrPort().Addr().Unmap() == resolver.Unmap() && n >= 2 &&
			binary.BigEndian.Uint16(buf) == binary.BigEndian.Uint16(id[:]) {
			return true
		}
	}
}

// tcpAnswered reports whether a TCP connection to addr was accepted or refused (either way the packet got out and
// came back).
func tcpAnswered(ctx context.Context, d Dialer, addr netip.AddrPort) bool {
	conn, err := d.DialTCP(ctx, addr)
	if err == nil {
		conn.Close()
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}
