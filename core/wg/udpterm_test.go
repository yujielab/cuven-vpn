package wg

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

var udpTermOffer = cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegUtm)

// udpTermStart starts a relay offering offer (egress allowing loopback and this host's address, the given egress
// when not nil) and returns the environment with a 标准 TCP-TERM and UDP-TERM configuration on HTTPS/3.
func udpTermStart(t *testing.T, offer cuventransport.NegSet, egress cuventransport.UDPTermEgress) *itestEnv {
	t.Helper()
	return udpTermStartWith(t, offer, egress, cuventransport.HTTPS3Options{})
}

// udpTermStartWith is udpTermStart with the relay's HTTPS/3 options.
func udpTermStartWith(t *testing.T, offer cuventransport.NegSet, egress cuventransport.UDPTermEgress,
	opts cuventransport.HTTPS3Options) *itestEnv {
	t.Helper()
	own, ok := hostAddr()
	if !ok {
		t.Skip("this host has no non-loopback IPv4 address for the device's destination")
	}
	env := itestStart(t, cuventransport.RelayConfig{
		Negotiation:   cuventransport.Negotiation{Offer: offer},
		EgressAllow:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.PrefixFrom(own, 32)},
		UDPTermEgress: egress,
	}, opts)
	env.cfg.TCPTermination, env.cfg.UDPTermination, env.cfg.Mode = true, true, ModeStandard
	env.cfg.Carriers = []Carrier{CarrierHTTPS3}
	return env
}

// udpEchoServer echoes UDP datagrams on this host's non-loopback address.
func udpEchoServer(t *testing.T) netip.AddrPort {
	t.Helper()
	own, _ := hostAddr()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func udpTermOpen(t *testing.T, env *itestEnv) (*Tunnel, *tunneltest.Device) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	tunnel, err := Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	awaitCarrier(t, tunnel)
	return tunnel, tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
}

// udpEcho sends payload on conn until the echo returns it, within 15 s.
func udpEcho(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := conn.Read(buf)
		if err == nil && bytes.Equal(buf[:n], payload) {
			return
		}
	}
	t.Fatal("no echo")
}

func udpTermFlows(tunnel *Tunnel) (terminated, fallback int) {
	trm := tunnel.mgr.trm
	trm.mu.Lock()
	defer trm.mu.Unlock()
	for _, f := range trm.udpState.flows {
		if f.fallback {
			fallback++
		} else {
			terminated++
		}
	}
	return
}

// countingEgress is the default egress's behaviour with counts, or a refusal.
type countingEgress struct {
	opened atomic.Int32
	refuse error
}

func (e *countingEgress) Open(_ context.Context, _ cuventransport.UDPTermSession, dst netip.AddrPort) (cuventransport.UDPTermFlow, error) {
	if e.refuse != nil {
		return nil, e.refuse
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return nil, err
	}
	e.opened.Add(1)
	return udpConnFlow{conn}, nil
}

type udpConnFlow struct{ *net.UDPConn }

func (f udpConnFlow) WriteToDestination(p []byte) error         { _, err := f.Write(p); return err }
func (f udpConnFlow) ReadFromDestination(p []byte) (int, error) { return f.Read(p) }

// An inner UDP echo through a terminated flow: the relay grants utm, the flow is the netstack's (not WireGuard's),
// its request reaches the relay's egress, and payloads from small to over the DATAGRAM room come back.
func TestUDPTermEcho(t *testing.T) {
	egress := &countingEgress{}
	env := udpTermStart(t, udpTermOffer, egress)
	echo := udpEchoServer(t)
	tunnel, device := udpTermOpen(t, env)
	if granted := tunnel.RelayGranted(); !granted.Has(cuventransport.NegUtm) || !granted.Has(cuventransport.NegTrm) {
		t.Fatalf("relay granted %v, want trm and utm", granted)
	}
	conn, err := device.DialUDP(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, size := range []int{1, 100, 1200, 1252} {
		payload := make([]byte, size)
		_, _ = rand.Read(payload)
		udpEcho(t, conn, payload)
	}
	if n := egress.opened.Load(); n != 1 {
		t.Fatalf("relay opened %d flows, want 1", n)
	}
	if terminated, fallback := udpTermFlows(tunnel); terminated != 1 || fallback != 0 {
		t.Fatalf("flows: %d terminated, %d fallen back", terminated, fallback)
	}
	// WireGuard carried none of it.
	for {
		select {
		case packet := <-env.server.tun.egress:
			if key, ok := parseUDP(packet); ok && key.dst == echo {
				t.Fatal("a terminated flow's packet went through WireGuard")
			}
			continue
		default:
		}
		break
	}
}

// DNS stays on WireGuard: a datagram to port 53 is not terminated.
func TestUDPTermDNSStaysWireGuard(t *testing.T) {
	env := udpTermStart(t, udpTermOffer, nil)
	tunnel, _ := udpTermOpen(t, env)
	up := makeTestPacket("192.0.2.2", "198.51.100.8", 200)
	up[22], up[23] = 0, 53
	if key, ok := parseUDP(up); !ok || key.dst.Port() != 53 {
		t.Fatalf("test packet: %v %v", key, ok)
	}
	if tunnel.mgr.trm.route(up) {
		t.Fatal("a DNS datagram was terminated")
	}
}

// The grant rules: no utm without the relay's offer, without trm, outside 标准, or without the client's switch; the
// flow then rides WireGuard.
func TestUDPTermGrantRules(t *testing.T) {
	for name, tc := range map[string]struct {
		offer  cuventransport.NegSet
		change func(*Config)
	}{
		"relay without -udp-termination": {offer: cuventransport.NegSetOf(cuventransport.NegTrm)},
		"relay without trm":              {offer: cuventransport.NegSetOf(cuventransport.NegUtm)},
		"client switch off":              {offer: udpTermOffer, change: func(c *Config) { c.UDPTermination = false }},
		"高安全":                            {offer: udpTermOffer, change: func(c *Config) { c.Mode = ModeHighSecurity }},
		"智能":                             {offer: udpTermOffer, change: func(c *Config) { c.Mode = ModeSmart }},
	} {
		t.Run(name, func(t *testing.T) {
			env := udpTermStart(t, tc.offer, nil)
			if tc.change != nil {
				tc.change(&env.cfg)
			}
			tunnel, _ := udpTermOpen(t, env)
			if tunnel.RelayGranted().Has(cuventransport.NegUtm) {
				t.Fatalf("relay granted %v", tunnel.RelayGranted())
			}
			up := makeTestPacket("192.0.2.2", "198.51.100.8", 200)
			up[22], up[23] = 0x01, 0xbb // destination port 443
			if tunnel.mgr.trm.route(up) {
				t.Fatal("a UDP flow was terminated without utm")
			}
		})
	}
}

// udpTestPacket is an IPv4 UDP packet of size bytes from source to destination, with no checksum (valid in IPv4).
func udpTestPacket(source, destination netip.AddrPort, size int) []byte {
	packet := makeTestPacket(source.Addr().String(), destination.Addr().String(), size)
	binary.BigEndian.PutUint16(packet[20:22], source.Port())
	binary.BigEndian.PutUint16(packet[22:24], destination.Port())
	binary.BigEndian.PutUint16(packet[24:26], uint16(size-20))
	packet[26], packet[27] = 0, 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(packet[10:12], ^uint16(sum))
	return packet
}

// A relay limit (503) sends the flow through WireGuard for its life; the netstack holds it no more.
func TestUDPTermLimitFallsBack(t *testing.T) {
	env := udpTermStart(t, udpTermOffer, &countingEgress{refuse: cuventransport.ErrUDPTermLimit})
	tunnel, _ := udpTermOpen(t, env)
	source, destination := netip.MustParseAddrPort("192.0.2.2:40000"), netip.MustParseAddrPort("198.51.100.8:443")
	deadline := time.Now().Add(15 * time.Second)
	for {
		_ = tunnel.WritePacket(udpTestPacket(source, destination, 200))
		select {
		case packet := <-env.server.tun.egress:
			if key, ok := parseUDP(packet); ok && key.dst == destination {
				if terminated, fallback := udpTermFlows(tunnel); terminated != 0 || fallback != 1 {
					t.Fatalf("flows: %d terminated, %d fallen back; want 0, 1", terminated, fallback)
				}
				return
			}
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			terminated, fallback := udpTermFlows(tunnel)
			t.Fatalf("the refused flow never reached WireGuard (flows %d %d)", terminated, fallback)
		}
	}
}

// Probe-visible behaviour is unchanged: a UDP-TERM request without the session's bearer, or on a connection with no
// carrier session, gets the decoy's answer, never 200 or 503.
func TestUDPTermUnverifiedGetsDecoy(t *testing.T) {
	env := udpTermStart(t, udpTermOffer, nil)
	tunnel, _ := udpTermOpen(t, env)
	c := tunnel.mgr.current.Load().conn.(*https3Carrier)
	status := func(authorization string) int {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		stream, err := c.client.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.CancelRead(0)
		defer stream.CancelWrite(0)
		if err := stream.SendRequestHeader((&http.Request{
			Method: http.MethodConnect, Proto: cuventransport.ConnectUDPProtocol, Host: c.authority,
			URL: &url.URL{Scheme: "https", Host: c.authority, Path: cuventransport.UDPTermPath(
				netip.MustParseAddrPort("169.254.169.254:443"))},
			Header: http.Header{http3.CapsuleProtocolHeader: {"?1"}, "Authorization": {authorization}},
		}).WithContext(ctx)); err != nil {
			t.Fatal(err)
		}
		response, err := stream.ReadResponse()
		if err != nil {
			return 0
		}
		return response.StatusCode
	}
	good, err := c.sideAuthorization(env.relayKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := status(good); got != http.StatusForbidden { // link-local is outside the egress policy
		t.Fatalf("verified request: %d, want 403", got)
	}
	for _, bad := range []string{"", "Bearer x", good + "x"} {
		if got := status(bad); got == http.StatusOK || got == http.StatusServiceUnavailable || got == http.StatusForbidden {
			t.Fatalf("unverified request (%q): %d, want the decoy's answer", bad, got)
		}
	}
}

// udpTermAnswer sends a UDP-TERM-shaped request with authorization on c's connection and returns the answer's
// status, header (Date left out) and body.
func udpTermAnswer(t *testing.T, c *https3Carrier, authorization string) (int, http.Header, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := c.client.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.CancelRead(0)
	if err := stream.SendRequestHeader((&http.Request{
		Method: http.MethodConnect, Proto: cuventransport.ConnectUDPProtocol, Host: c.authority,
		URL: &url.URL{Scheme: "https", Host: c.authority, Path: cuventransport.UDPTermPath(
			netip.MustParseAddrPort("192.0.2.9:4433"))},
		Header: http.Header{http3.CapsuleProtocolHeader: {"?1"}, "Authorization": {authorization}},
	}).WithContext(ctx)); err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	header := response.Header.Clone()
	header.Del("Date")
	return response.StatusCode, header, body
}

// Byte for byte, an unverified UDP-TERM request gets what it got before UDP-TERM existed: the same answer from a
// relay with -udp-termination as from one without it (status, headers and body), for a missing and a wrong bearer.
func TestUDPTermDecoyUnchanged(t *testing.T) {
	answers := map[bool][][]any{}
	for _, offer := range []bool{false, true} {
		set := cuventransport.NegSetOf(cuventransport.NegTrm)
		if offer {
			set = udpTermOffer
		}
		env := udpTermStart(t, set, nil)
		tunnel, _ := udpTermOpen(t, env)
		if tunnel.RelayGranted().Has(cuventransport.NegUtm) != offer {
			t.Fatalf("offer %v: granted %v", offer, tunnel.RelayGranted())
		}
		c := tunnel.mgr.current.Load().conn.(*https3Carrier)
		for _, authorization := range []string{"", "Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
			status, header, body := udpTermAnswer(t, c, authorization)
			answers[offer] = append(answers[offer], []any{status, header, body})
		}
	}
	for i := range answers[false] {
		before, after := answers[false][i], answers[true][i]
		if before[0] != after[0] || !reflect.DeepEqual(before[1], after[1]) || !bytes.Equal(before[2].([]byte), after[2].([]byte)) {
			t.Fatalf("request %d: without utm %v %v (%d B), with utm %v %v (%d B)", i, before[0], before[1],
				len(before[2].([]byte)), after[0], after[1], len(after[2].([]byte)))
		}
		t.Logf("request %d: %v, %d B body", i, after[0], len(after[2].([]byte)))
		if s := after[0].(int); s == http.StatusOK || s == http.StatusServiceUnavailable || s == http.StatusForbidden {
			t.Fatalf("request %d: %d is not the decoy's", i, s)
		}
	}
}

// The relay keeps no destination: UDP-TERM's counters are a fixed set of totals, the same keys before and after
// flows to two destinations, and a closed flow leaves no state behind.
func TestUDPTermRelayKeepsNoDestination(t *testing.T) {
	counters := &cuventransport.RelayCounters{}
	env := udpTermStartWith(t, udpTermOffer, nil, cuventransport.HTTPS3Options{Counters: counters})
	before := counters.Snapshot()
	tunnel, device := udpTermOpen(t, env)
	for range 2 {
		echo := udpEchoServer(t)
		conn, err := device.DialUDP(echo)
		if err != nil {
			t.Fatal(err)
		}
		udpEcho(t, conn, []byte("x"))
		conn.Close()
	}
	after := counters.Snapshot()
	if len(after) != len(before) {
		t.Fatalf("counter keys changed: %d before, %d after", len(before), len(after))
	}
	for key := range after {
		if _, ok := before[key]; !ok {
			t.Fatalf("new counter %q", key)
		}
	}
	if after["udp_term_flows"] != 2 {
		t.Fatalf("udp_term_flows %d, want 2", after["udp_term_flows"])
	}
	_ = tunnel
}

// A carrier change: the terminated flow's request ends with its connection and its routing is forgotten; the app's
// next datagram on the same socket opens a new flow on the new carrier.
func TestUDPTermCarrierChange(t *testing.T) {
	egress := &countingEgress{}
	env := udpTermStart(t, udpTermOffer, egress)
	echo := udpEchoServer(t)
	tunnel, device := udpTermOpen(t, env)
	conn, err := device.DialUDP(echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	udpEcho(t, conn, []byte("before"))
	old := tunnel.mgr.current.Load().conn.(*https3Carrier)
	old.conn.CloseWithError(0, "")
	deadline := time.Now().Add(20 * time.Second)
	for {
		if ac := tunnel.mgr.current.Load(); ac != nil && ac.conn != carrierConn(old) {
			if c, ok := ac.conn.(*https3Carrier); ok && handshakeComplete(c) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("no new carrier")
		}
		time.Sleep(10 * time.Millisecond)
	}
	udpEcho(t, conn, []byte("after"))
	if n := egress.opened.Load(); n != 2 {
		t.Fatalf("relay opened %d flows, want 2 (one per carrier)", n)
	}
}

// udpTermDownload fetches size bytes over HTTP/3 from a server on the host, from a QUIC client on the device,
// through the tunnel; it returns the elapsed time.
func udpTermDownload(t *testing.T, env *itestEnv, size int) (*Tunnel, time.Duration) {
	t.Helper()
	own, _ := hostAddr()
	serverTLS, roots, _ := newTLSConfig(t, testServerName)
	serverTLS = serverTLS.Clone()
	serverTLS.NextProtos = []string{http3.NextProtoH3}
	body := make([]byte, size)
	_, _ = rand.Read(body)
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)))
	if err != nil {
		t.Fatal(err)
	}
	// The device's TUN is 1280 (1252 B UDP payloads): both ends start below it, as apps behind a 1280 TUN do.
	quicConf := &quic.Config{InitialPacketSize: udpTermInnerPacket}
	server := &http3.Server{TLSConfig: serverTLS, QUICConfig: quicConf, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	})}
	go func() { _ = server.Serve(udp) }()
	t.Cleanup(func() { server.Close(); udp.Close() })
	target := udp.LocalAddr().(*net.UDPAddr).AddrPort()

	tunnel, device := udpTermOpen(t, env)
	pc, err := device.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: pc}
	t.Cleanup(func() { transport.Close() })
	client := &http.Client{Transport: &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: testServerName, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig:      quicConf,
		Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			return transport.DialEarly(ctx, net.UDPAddrFromAddrPort(target), tlsConf, conf)
		},
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	started := time.Now()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+target.String()+"/", nil)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("download: %d bytes, %v", len(got), err)
	}
	return tunnel, time.Since(started)
}

// An inner QUIC h3 download through terminated flows: an HTTP/3 client on the device fetches 4 MiB from an
// HTTP/3 server on the host, every byte crossing the relay as UDP-TERM datagrams.
func TestUDPTermQUICDownload(t *testing.T) {
	env := udpTermStart(t, udpTermOffer, nil)
	tunnel, elapsed := udpTermDownload(t, env, 4<<20)
	t.Logf("4 MiB in %v (%.1f Mbit/s, loopback)", elapsed, float64(4<<20)*8/elapsed.Seconds()/1e6)
	if terminated, _ := udpTermFlows(tunnel); terminated != 1 {
		t.Fatalf("%d terminated flows, want 1", terminated)
	}
}

// The clean h3 cell's ceiling in process: the downstream wire bytes (outer IP/UDP included) per byte of the inner
// h3 body, with the lean wire on (the final row), and the goodput ceiling that implies on a 20 Mbit/s link.
// Logged, not asserted: the lab decides. Solomon over WireGuard is ≈17.61 at its ceiling (solomon-goodput.md).
func TestUDPTermWireOverhead(t *testing.T) {
	lean := cuventransport.LeanWire()
	cuventransport.SetLeanWire(true)
	t.Cleanup(func() { cuventransport.SetLeanWire(lean) })
	env := udpTermStart(t, udpTermOffer, nil)
	var down, packets atomic.Int64
	observe := func(up bool, size int) {
		if !up {
			down.Add(int64(size + 28))
			packets.Add(1)
		}
	}
	env.quic.observe.Store(&observe)
	const size = 8 << 20
	_, elapsed := udpTermDownload(t, env, size)
	ratio := float64(down.Load()) / size
	t.Logf("%d MiB: %d downstream packets, %d wire bytes, %.4f wire bytes per body byte, mean packet %d B; "+
		"20 Mbit/s ceiling %.2f Mbit/s (%v)", size>>20, packets.Load(), down.Load(), ratio,
		down.Load()/max(packets.Load(), 1), 20/ratio, elapsed)
}

// A flow whose first packet the netstack dropped (here: a bad IPv4 header checksum) is not black-holed: once
// udpTermOpenWait has passed without an open, its packets go through WireGuard.
func TestUDPTermUnopenedFlowFallsBack(t *testing.T) {
	env := udpTermStart(t, udpTermOffer, nil)
	tunnel, _ := udpTermOpen(t, env)
	trm := tunnel.mgr.trm
	var offset atomic.Int64
	trm.mu.Lock()
	trm.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	trm.mu.Unlock()
	packet := udpTestPacket(netip.MustParseAddrPort("192.0.2.2:40001"), netip.MustParseAddrPort("198.51.100.8:443"), 200)
	packet[10] ^= 0xff // the netstack drops it
	if !trm.route(packet) {
		t.Fatal("the first packet was not terminated")
	}
	if !trm.route(packet) {
		t.Fatal("a packet within the open wait left the netstack")
	}
	offset.Store(int64(udpTermOpenWait + time.Second))
	if trm.route(packet) {
		t.Fatal("an unopened flow still went to the netstack after the open wait")
	}
	if _, fallback := udpTermFlows(tunnel); fallback != 1 {
		t.Fatalf("%d flows fallen back, want 1", fallback)
	}
}

// udpTermInnerPacket is the test apps' QUIC packet size: 1200 (QUIC's minimum), or UDPTERM_INNER for the overhead
// measurement (1252 fills a 1280 TUN, as apps that probe the path do).
var udpTermInnerPacket = func() uint16 {
	if n, err := strconv.Atoi(os.Getenv("UDPTERM_INNER")); err == nil && n >= 1200 && n <= 1252 {
		return uint16(n)
	}
	return 1200
}()

var _ cuventransport.UDPTermFlowPath = (*udpTermSession)(nil)
