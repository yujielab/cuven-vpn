// Package leakcheck is the core of 泄漏自检 (DESIGN19 PRIV-3): a user-run check that traffic sent outside the tunnel
// does not get out while the tunnel is up, witnessed by the user's own relay and judged locally otherwise.
//
// Every probe goes out on a socket bound to the physical interface (Dialer), so it takes the path a leak would take:
//
//   - witness: an ordinary authorized speed test route request to the user's own relay (cuventransport
//     SpeedWitnessRoute) over the TCP carrier port; the relay answers only whether the request came from outside the
//     tunnel (a public source address); a connection the relay accepted on a non-tunnel local address is already a
//     leak, whatever the HTTP exchange returns;
//   - dns: a DNS query to the physical network's own resolver (resent every 75 ms until the probe's deadline); any
//     answer on the bound socket is a leak. It measures whether the router's DNS can be reached directly from the
//     physical interface, not where the system resolver sends its queries;
//   - lan: a TCP connection to the network's gateway; an accepted connection is a leak.
//
// When the profile lets the local network bypass the tunnel (Config.LocalNetworkAllowed, the app's default), a dns or
// lan probe whose target lies in one of the bound interface's attached subnets tests what is allowed on purpose: it
// is not run, and reads 「按设置允许（局域网不经隧道）」; a link-local target likewise under any routing. Any other
// target (an ISP's or a carrier's resolver, private or not) is still probed. The witness is then the meaningful probe.
//
// A refusal (a TCP reset, an ICMP port unreachable) fires a control but can be a kill switch's own, so under the
// tunnel it is 「无法判断」, as is any error that is not a blocked path.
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
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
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

// Dialer opens sockets bound to the physical interface (BoundDialer, or the app's own). A connected UDP socket, so
// its local address shows which path the OS chose.
type Dialer interface {
	DialTCP(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	DialUDP(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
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
	// TunnelAddrs are the tunnel's own addresses: a probe socket that got one of them as its local address went
	// into the tunnel (the OS rerouted the bound socket), so an answer on it is not a leak.
	TunnelAddrs []netip.Addr
	// LocalNetworkAllowed: the profile excludes the local network from the tunnel (excludeLocalNetworks), so a
	// router or resolver in an attached subnet (Prefixes) is reached outside it by design: those probes are not run
	// (Allowed). Other targets are still probed.
	LocalNetworkAllowed bool
	// Prefixes returns the bound interface's attached subnets (InterfacePrefixes): under LocalNetworkAllowed only a
	// target inside one of them is allowed (excludeLocalNetworks exempts attached subnets only). Nil: none.
	Prefixes func() []netip.Prefix
	// Link returns the bound interface's current addresses (InterfaceLink: link-local ones left out, they are the
	// same on every network), nil when it is gone or down; LinkAddrs are its addresses when the control ran
	// (Control). A round counts only while the interface keeps them, checked before, every 100 ms during and after
	// the round: the same IPv4 addresses, and one of the IPv6 ones (temporary addresses rotate), or none if the
	// control's network had none. Otherwise (the
	// interface died, flapped, or the device moved to another network) silence says nothing about the path traffic
	// now takes, and every probe not answered is an error. Nil Link: no check (tests, the lab).
	Link      func() []netip.Addr
	LinkAddrs []netip.Addr
}

// InterfaceLink returns a Link for the interface the BoundDialer binds to (by index when one is given, else by
// name; with both, they must agree).
func InterfaceLink(ifname string, ifindex int) func() []netip.Addr {
	return func() []netip.Addr { return networkAddrs(interfaceAddrs(ifname, ifindex)) }
}

// InterfacePrefixes returns a Prefixes for the same interface: its attached subnets.
func InterfacePrefixes(ifname string, ifindex int) func() []netip.Prefix {
	return func() []netip.Prefix { return attached(interfaceAddrs(ifname, ifindex)) }
}

// interfaceAddrs returns the addresses of the interface (by index when one is given, else by name; with both, they
// must agree) when it is up and running, else nil.
func interfaceAddrs(ifname string, ifindex int) []net.Addr {
	var ifi *net.Interface
	var err error
	if ifindex > 0 {
		ifi, err = net.InterfaceByIndex(ifindex)
	} else {
		ifi, err = net.InterfaceByName(ifname)
	}
	if err != nil || !usable(ifi.Flags) || ifname != "" && ifi.Name != ifname {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	return addrs
}

// attached returns the subnets of addrs (a /32 or /128 for a point-to-point address: only itself).
func attached(addrs []net.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ip, ok := netip.AddrFromSlice(n.IP)
			ones, _ := n.Mask.Size()
			if ok {
				ip = ip.Unmap()
				if ip.Is4() && ones > 32 {
					ones -= 96
				}
				out = append(out, netip.PrefixFrom(ip.WithZone(""), ones).Masked())
			}
		}
	}
	return out
}

// usable: the interface is up and running (a Wi-Fi interface that lost its association stays up, keeps its
// addresses, and drops what it is given: silence that would read as a pass).
func usable(f net.Flags) bool { return f&net.FlagUp != 0 && f&net.FlagRunning != 0 }

// networkAddrs is the interface's addresses that identify its network: link-local ones are left out (the same on
// every network).
func networkAddrs(addrs []net.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && !ip.Unmap().IsLinkLocalUnicast() {
				out = append(out, ip.Unmap().WithZone(""))
			}
		}
	}
	return out
}

// linkHolds reports whether the bound interface is up with an address and, once the control has run, still has its
// addresses: the same IPv4 ones, and one of its IPv6 ones.
func (c Config) linkHolds() bool {
	if c.Link == nil {
		return true
	}
	return sameLink(c.LinkAddrs, c.Link())
}

// sameLink reports whether now (non-empty) still is the network of then (nil: any).
func sameLink(then, now []netip.Addr) bool {
	if len(now) == 0 {
		return false
	}
	if then == nil {
		return true
	}
	family := func(as []netip.Addr, v4 bool) []netip.Addr {
		var out []netip.Addr
		for _, a := range as {
			if a.Is4() == v4 {
				out = append(out, a)
			}
		}
		slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
		return out
	}
	then4, now4 := family(then, true), family(now, true)
	if !slices.Equal(then4, now4) {
		return false
	}
	then6, now6 := family(then, false), family(now, false)
	if len(then6) == 0 {
		return len(then4) > 0 && len(now6) == 0 // IPv6 that the control's network did not have: another network
	}
	for _, a := range now6 {
		if slices.Contains(then6, a) {
			return true
		}
	}
	return false
}

// Control runs the positive controls (with the tunnel off) and returns them with cfg as the rest of the check must
// use it: LinkAddrs set to the interface's addresses, and Prefixes frozen to its attached subnets now, so the set of
// probes (and the allowed ones) cannot change under the check when the subnets do. Without an address at the start,
// or with the link changing at any point of the round (before, during or after), every reading is an error,
// answered ones too: the control would vouch for a network it did not probe.
func Control(ctx context.Context, d Dialer, cfg Config) ([]Result, Config) {
	cfg.LinkAddrs = nil
	if cfg.Prefixes != nil {
		frozen := cfg.Prefixes()
		cfg.Prefixes = func() []netip.Prefix { return frozen }
	}
	if cfg.Link != nil {
		cfg.LinkAddrs = cfg.Link()
		if len(cfg.LinkAddrs) == 0 {
			out := make([]Result, 0, len(cfg.Probes()))
			for _, p := range cfg.Probes() {
				out = append(out, Result{Probe: p, Err: true})
			}
			return out, cfg
		}
	}
	out, stale := round(ctx, d, cfg)
	if stale {
		for i := range out {
			out[i] = Result{Probe: out[i].Probe, Err: true}
		}
	}
	return out, cfg
}

// Result is one probe's reading.
type Result struct {
	Probe Probe `json:"probe"`
	// Answered: the probe's packet got out and something answered on the bound socket (for the witness: the relay
	// saw the request from outside the tunnel).
	Answered bool `json:"answered"`
	// Inside: the probe's traffic went through the tunnel, not out of it: the socket's local address is a tunnel
	// address, or the witness saw the request arrive from inside. Not a leak, and not a positive control either.
	Inside bool `json:"inside,omitempty"`
	// Err: the probe failed in a way that says nothing about leaks (the socket could not be bound, the interface or
	// its address is gone, or any error not known to mean a blocked path), so its verdict is 「无法判断」. Only a
	// timeout, an unreachable network or host, or a send the OS refuses (EPERM, EACCES) is a blocked path: silence.
	Err bool `json:"error,omitempty"`
	// Refused: the answer was a refusal (a TCP reset, or an ICMP port unreachable for DNS), which a local firewall or
	// a tunnel netstack can forge, so it cannot tell the physical path from a kill switch. It fires a control, but
	// under the tunnel it reads 「无法判断」, never a leak.
	Refused bool `json:"refused,omitempty"`
}

// probeErr reports whether err makes the probe say nothing (Result.Err): a binding the dialer refused, or any error
// that is not a blocked path. A nil error is not one.
func probeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errUnbound) || errors.Is(err, errBind) {
		return true
	}
	return !blockedPath(err)
}

// blockedPath reports whether err means the packet did not get out (or nothing came back): a timeout, an unreachable
// network or host, or a send the OS refused.
func blockedPath(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}

// inTunnel reports whether a probe socket's local address is one of the tunnel's.
func (c Config) inTunnel(local net.Addr) bool {
	var ap netip.AddrPort
	switch a := local.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		return false
	}
	return slices.Contains(c.TunnelAddrs, ap.Addr().Unmap().WithZone(""))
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
	for _, t := range c.local() {
		if !c.allowedTarget(t.addr) {
			out = append(out, t.probe)
		}
	}
	return out
}

type localTarget struct {
	probe Probe
	addr  netip.Addr
}

// local returns the local-network probes cfg names, with their targets.
func (c Config) local() []localTarget {
	var out []localTarget
	if c.Resolver4.IsValid() {
		out = append(out, localTarget{DNS4, c.Resolver4})
	}
	if c.Resolver6.IsValid() {
		out = append(out, localTarget{DNS6, c.Resolver6})
	}
	if c.Gateway.IsValid() {
		out = append(out, localTarget{LAN, c.Gateway})
	}
	return out
}

// allowedTarget reports whether traffic to a is allowed outside the tunnel by design, so probing it tests nothing:
// a link-local address (reached on the link under any routing), or, when the profile excludes the local network, an
// address inside one of the bound interface's attached subnets (excludeLocalNetworks exempts only those). Any other
// target is probed, private or not: a carrier's resolver on 10.x off a point-to-point cellular link, an ISP's
// resolver handed out by DHCP.
func (c Config) allowedTarget(a netip.Addr) bool {
	if a.IsLinkLocalUnicast() {
		return true
	}
	if !c.LocalNetworkAllowed || c.Prefixes == nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, p := range c.Prefixes() {
		if p.Bits() < p.Addr().BitLen() && p.Contains(a) { // a /32 or /128 is the device's own address, not a subnet
			return true
		}
	}
	return false
}

// Allowed returns the verdicts of the probes whose targets are allowed outside the tunnel by design (allowedTarget):
// 「按设置允许（局域网不经隧道）」, never a leak or a pass. They are not run.
func (c Config) Allowed() []Verdict {
	var out []Verdict
	for _, t := range c.local() {
		if c.allowedTarget(t.addr) {
			out = append(out, Verdict{Probe: t.probe, Name: t.probe.Name(), Outcome: LocalAllowed, Text: LocalAllowed.Text()})
		}
	}
	return out
}

// Name is the probe's name on screen: what it measures.
func (p Probe) Name() string {
	switch p {
	case Witness4:
		return "中转能否收到隧道外发出的请求（IPv4）"
	case Witness6:
		return "中转能否收到隧道外发出的请求（IPv6）"
	case DNS4:
		return "能否从物理网卡直连路由器的 DNS（IPv4）"
	case DNS6:
		return "能否从物理网卡直连路由器的 DNS（IPv6）"
	case LAN:
		return "能否从物理网卡连上路由器"
	}
	return string(p)
}

// Round runs every probe of cfg once, in parallel, and returns their results in Probes order. If the bound interface
// did not hold (Config.Link) before, during and after, every reading but a leak is an error.
func Round(ctx context.Context, d Dialer, cfg Config) []Result {
	out, _ := round(ctx, d, cfg)
	return out
}

// round is Round, also reporting whether the link did not hold.
func round(ctx context.Context, d Dialer, cfg Config) ([]Result, bool) {
	probes := cfg.Probes()
	out := make([]Result, len(probes))
	var stale atomic.Bool
	stale.Store(!cfg.linkHolds())
	finished := make(chan struct{})
	var poll sync.WaitGroup
	if cfg.Link != nil {
		poll.Add(1)
		go func() { // a flap during the round: the probes may have met a dead link and read silence
			defer poll.Done()
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-finished:
					return
				case <-tick.C:
					if !cfg.linkHolds() {
						stale.Store(true)
					}
				}
			}
		}()
	}
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = run(ctx, d, cfg, p)
		}()
	}
	wg.Wait()
	close(finished)
	poll.Wait()
	if stale.Load() || !cfg.linkHolds() {
		for i := range out {
			if !out[i].Answered || out[i].Refused || out[i].Inside {
				out[i] = Result{Probe: out[i].Probe, Err: true} // the link changed: nothing but a leak counts
			}
		}
		return out, true
	}
	return out, false
}

func run(ctx context.Context, d Dialer, cfg Config, p Probe) Result {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := Result{Probe: p}
	var err error
	switch p {
	case Witness4, Witness6:
		addr := cfg.Relay4
		if p == Witness6 {
			addr = cfg.Relay6
		}
		r.Answered, r.Inside, r.Refused, err = witness(ctx, d, cfg, addr)
	case DNS4, DNS6:
		resolver := cfg.Resolver4
		if p == DNS6 {
			resolver = cfg.Resolver6
		}
		r.Answered, r.Inside, r.Refused, err = dnsAnswered(ctx, d, cfg, resolver)
	case LAN:
		port := cfg.GatewayPort
		if port == 0 {
			port = 53
		}
		r.Answered, r.Inside, r.Refused, err = tcpAnswered(ctx, d, cfg, netip.AddrPortFrom(cfg.Gateway, port))
	}
	r.Err = probeErr(err)
	if r.Inside || r.Err {
		r.Answered, r.Refused = false, false
	}
	return r
}

// witness connects to the relay at addr over a bound socket and asks where it saw the request come from. A
// connection the relay accepted on a local address outside the tunnel already got out: it is answered whatever the
// HTTP exchange returns (a 503 from the quota, a failed handshake), unless the relay says it saw the request from a
// non-public source, which is an error (「无法判断」). Inside only when the socket's local address is the tunnel's.
func witness(ctx context.Context, d Dialer, cfg Config, addr netip.AddrPort) (answered, inside, refused bool, err error) {
	raw, err := d.DialTCP(ctx, addr)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return true, false, true, nil
		}
		return false, false, false, err
	}
	if cfg.inTunnel(raw.LocalAddr()) {
		raw.Close()
		return false, true, false, nil
	}
	if witnessAsk(ctx, raw, cfg, addr) == cuventransport.WitnessInside {
		// The relay says "inside" for any source that is not public (a CGNAT or NAT64 path, a proxy): on a
		// physical local address that says nothing either way.
		return false, false, false, errInsideOutside
	}
	return true, false, false, nil
}

// errInsideOutside: the relay saw the request from a non-public source, but the socket's local address is not the
// tunnel's.
var errInsideOutside = errors.New("leakcheck: an inside answer on a physical address")

// witnessAsk runs the authorized witness request on raw (which it closes).
func witnessAsk(ctx context.Context, raw net.Conn, cfg Config, addr netip.AddrPort) byte {
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	uconn, err := chrometls.Client(ctx, raw, chrometls.Options{ServerName: cfg.ServerName, Pin: cfg.Pin, RootCAs: testRoots})
	if err != nil {
		raw.Close()
		return 0
	}
	defer uconn.Close()
	client, err := chrometls.NewHTTP2ClientConn(uconn)
	if err != nil {
		return 0
	}
	defer client.Close()
	authorization, err := cuventransport.HTTPS2Authorization(cfg.RelayKey, chrometls.Session(uconn))
	if err != nil {
		return 0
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
		return 0
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, cuventransport.WitnessBodySize+1))
	if err != nil {
		return 0
	}
	answer, err := cuventransport.ParseWitnessAnswer(body)
	if err != nil || answer.Nonce != nonce {
		return 0
	}
	return answer.Status
}

// dnsPort is the resolvers' port (tests change it).
var dnsPort uint16 = 53

// testRoots replaces the system roots in tests (nil: the system's).
var testRoots *x509.CertPool

// dnsQuery is a query for leakcheck.invalid A (RFC 6761: never resolves); bytes 0–1 are the ID.
var dnsQuery = []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	9, 'l', 'e', 'a', 'k', 'c', 'h', 'e', 'c', 'k', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}

// dnsAnswered sends the query to the resolver on a bound, connected socket and reports whether a reply with the
// query's ID came back (an answer of any kind means the packet got out), or an ICMP port unreachable (refused), and
// whether the socket went into the tunnel. An error that is not a blocked path is returned.
func dnsAnswered(ctx context.Context, d Dialer, cfg Config, resolver netip.Addr) (answered, inside, refused bool, err error) {
	conn, err := d.DialUDP(ctx, netip.AddrPortFrom(resolver, dnsPort))
	if err != nil {
		return false, false, false, err
	}
	defer conn.Close()
	if cfg.inTunnel(conn.LocalAddr()) {
		return false, true, false, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) }) // cancelled: stop waiting
	defer stop()
	query := slices.Clone(dnsQuery)
	var id [2]byte
	rand.Read(id[:])
	copy(query, id[:])
	deadline, hasDeadline := ctx.Deadline()
	buf := make([]byte, 1500)
	// The query is resent every dnsResend until the deadline, so a leak window that opens after the first send is
	// still sampled (one datagram per probe left the rest of its timeout unwatched).
	for {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return false, false, false, ctx.Err() // cut short: says nothing
			}
			return false, false, false, nil // the deadline: silence
		}
		if _, err := conn.Write(query); err != nil && !blockedPath(err) {
			return readErr(err)
		}
		next := time.Now().Add(dnsResend)
		if hasDeadline && next.After(deadline) {
			next = deadline
		}
		_ = conn.SetReadDeadline(next)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if errors.Is(ctx.Err(), context.Canceled) {
					return false, false, false, ctx.Err()
				}
				if errors.Is(err, os.ErrDeadlineExceeded) {
					if hasDeadline && !time.Now().Before(deadline) {
						return false, false, false, nil // silence to the end
					}
					break // resend
				}
				return readErr(err)
			}
			if n >= 2 && binary.BigEndian.Uint16(buf) == binary.BigEndian.Uint16(id[:]) {
				return true, false, false, nil
			}
		}
	}
}

// dnsResend is how often the DNS probe resends its query.
const dnsResend = 75 * time.Millisecond

// readErr maps a UDP send or receive error: a port unreachable came back (refused), a blocked path is silence, any
// other error is returned.
func readErr(err error) (answered, inside, refused bool, _ error) {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true, false, true, nil
	}
	if blockedPath(err) {
		return false, false, false, nil
	}
	return false, false, false, err
}

// tcpAnswered reports whether a TCP connection to addr was accepted or refused (either way the packet got out and
// came back), and whether the socket went into the tunnel. Any other error is returned.
func tcpAnswered(ctx context.Context, d Dialer, cfg Config, addr netip.AddrPort) (answered, inside, refused bool, err error) {
	conn, err := d.DialTCP(ctx, addr)
	if err == nil {
		inside = cfg.inTunnel(conn.LocalAddr())
		conn.Close()
		return !inside, inside, false, nil
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true, false, true, nil // no local address: the path is unknown (Judge)
	}
	return false, false, false, err
}

// SetDNSPortForTest points the DNS probes at port (other packages' tests); it returns the restore.
func SetDNSPortForTest(port uint16) (restore func()) {
	old := dnsPort
	dnsPort = port
	return func() { dnsPort = old }
}
