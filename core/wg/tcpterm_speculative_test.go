package wg

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// specDelay is the forwarder's delay each way in these tests: a 100 ms round trip, so "before the relay's answer"
// is a wide window and not a race of the test's own.
const specDelay = 50 * time.Millisecond

// specStart starts a relay offering offer whose egress allows loopback, behind a forwarder with specDelay, and
// returns the environment with the speculative first flight's switches on and a 标准 TCP-TERM configuration whose
// app remembers the relay granting spc.
func specStart(t *testing.T, offer cuventransport.NegSet) *itestEnv {
	t.Helper()
	return specStartWith(t, offer, cuventransport.HTTPS3Options{})
}

// specStartWith is specStart with the relay's HTTPS/3 options (a decoy site, for the tell check).
func specStartWith(t *testing.T, offer cuventransport.NegSet, opts cuventransport.HTTPS3Options) *itestEnv {
	t.Helper()
	allow := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if own, ok := hostAddr(); ok {
		allow = append(allow, netip.PrefixFrom(own, 32))
	}
	env := itestStart(t, cuventransport.RelayConfig{
		Negotiation: cuventransport.Negotiation{Offer: offer},
		EgressAllow: allow,
	}, opts)
	env.quic.delay.Store(int64(specDelay))
	// 握手合并 is the push's default; the tests of this package may leave it off.
	optimistic, speculative, coalesce := tcpTermOptimistic.Load(), tcpTermSpeculative.Load(), coalescing.Load()
	SetTCPTermOptimistic(true)
	SetSpeculativeFirstFlight(true)
	EnableCoalescing(true)
	t.Cleanup(func() {
		SetTCPTermOptimistic(optimistic)
		SetSpeculativeFirstFlight(speculative)
		EnableCoalescing(coalesce)
	})
	env.cfg.TCPTermination, env.cfg.Mode, env.cfg.RelayGrantedSpeculative = true, ModeStandard, true
	env.cfg.CertificatePin = env.pin // the pin-only rule (earlyReady)
	env.cfg.Carriers = []Carrier{CarrierHTTPS3}
	return env
}

// hostAddr is a non-loopback IPv4 address of this host. The device's connections in these tests go there: a
// device never sends to loopback through its tunnel (the netstack drops such packets as martians), and the relay's
// egress policy refuses the host's own addresses unless the test allows this one.
func hostAddr() (netip.Addr, bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipnet.IP.To4()); ok && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}

// specEchoServer echoes TCP connections on the host's non-loopback address; the test is skipped on a host that
// has none.
func specEchoServer(t *testing.T) string {
	t.Helper()
	own, ok := hostAddr()
	if !ok {
		t.Skip("this host has no non-loopback IPv4 address for the device's destination")
	}
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(own, 0).String())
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

func specOpen(t *testing.T, ctx context.Context, cfg Config) *Tunnel {
	t.Helper()
	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

// specEcho dials destination from the device and checks one line both ways.
func specEcho(t *testing.T, ctx context.Context, device *tunneltest.Device, destination string) net.Conn {
	t.Helper()
	conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(destination))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	specLine(t, conn)
	return conn
}

func specLine(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(conn).ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo: %q, %v", line, err)
	}
}

func awaitCarrier(t *testing.T, tunnel *Tunnel) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for tunnel.Carrier() == "" {
		if time.Now().After(deadline) {
			t.Fatal("no carrier was installed")
		}
		select {
		case <-tunnel.Done():
			t.Fatalf("the tunnel closed: %v", tunnel.failed())
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// The speculative first flight end to end: Open returns before the relay's answer (no carrier is installed yet), a
// TCP connection the device opens at once leaves in that flight and is served, and the tunnel then completes its
// opening: the carrier is installed with trm and spc granted, the flow opened speculatively keeps working, later
// flows use the installed carrier, and WireGuard carries everything else.
func TestSpeculativeFirstFlight(t *testing.T) {
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	echo := specEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	opens := SpeculativeOpens()
	started := time.Now()
	tunnel := specOpen(t, ctx, env.cfg)
	ready := time.Since(started)
	if carrier := tunnel.Carrier(); carrier != "" {
		t.Fatalf("Open returned with carrier %q installed after %v: not an early return", carrier, ready)
	}
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	first := specEcho(t, ctx, device, echo)
	firstByte := time.Since(started)
	if got := SpeculativeOpens() - opens; got != 1 {
		t.Fatalf("%d streams opened speculatively, want 1", got)
	}
	// Two round trips (handshake, then the shared flight) plus the test host's work; the unchanged opening needs
	// three before the first byte. Logged, not asserted: the bound belongs to the lab.
	t.Logf("ready after %v, first byte after %v (round trip %v)", ready, firstByte, 2*specDelay)

	awaitCarrier(t, tunnel)
	if granted := tunnel.RelayGranted(); !granted.Has(cuventransport.NegTrm) || !granted.Has(cuventransport.NegSpc) {
		t.Fatalf("relay granted %v, want trm and spc", granted)
	}
	if tunnel.mgr.trm.spec.Load() != nil || tunnel.mgr.trm.speculating() != nil {
		t.Fatal("speculation outlived the first carrier's install")
	}
	specLine(t, first) // the speculative flow lives on, on what is now the carrier's connection
	specEcho(t, ctx, device, echo)
	if got := SpeculativeOpens() - opens; got != 1 {
		t.Fatalf("a flow after the install opened speculatively (%d)", got)
	}
	// WireGuard: the handshake completed in the background and carries non-TCP packets both ways.
	awaitWireGuard(t, tunnel, env.server.tun)
	if err := tunnel.failed(); err != nil {
		t.Fatal(err)
	}
}

// The switch off (the default), the app's bit missing, or a mode other than 标准: Open is unchanged. It returns with
// the carrier installed, nothing opens speculatively, and outside 标准 neither trm nor spc is asked for. 高安全 never
// speculates.
func TestSpeculativeFirstFlightGates(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"switch off":   func(*Config) { SetSpeculativeFirstFlight(false) },
		"no app bit":   func(c *Config) { c.RelayGrantedSpeculative = false },
		"高安全":          func(c *Config) { c.Mode = ModeHighSecurity },
		"智能":           func(c *Config) { c.Mode = ModeSmart },
		"mode unset":   func(c *Config) { c.Mode = ModeUnset },
		"no TCP-TERM":  func(c *Config) { c.TCPTermination = false },
		"optimism off": func(*Config) { SetTCPTermOptimistic(false) },
	} {
		t.Run(name, func(t *testing.T) {
			env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
			cfg := env.cfg
			change(&cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			opens := SpeculativeOpens()
			tunnel := specOpen(t, ctx, cfg)
			if tunnel.Carrier() != "https3" {
				t.Fatalf("Open returned before its carrier was installed (%q)", tunnel.Carrier())
			}
			if tunnel.mgr.flightWritten != nil {
				t.Fatal("the opening was armed for an early return")
			}
			standard := cfg.Mode == ModeStandard && cfg.TCPTermination
			granted := tunnel.RelayGranted()
			if granted.Has(cuventransport.NegTrm) != standard {
				t.Fatalf("trm granted %v in this mode", granted.Has(cuventransport.NegTrm))
			}
			if wantSpc := standard && tcpTermSpeculative.Load(); granted.Has(cuventransport.NegSpc) != wantSpc {
				t.Fatalf("spc granted %v, want %v", granted.Has(cuventransport.NegSpc), wantSpc)
			}
			if standard {
				device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
				specEcho(t, ctx, device, specEchoServer(t))
			}
			if SpeculativeOpens() != opens {
				t.Fatal("a stream opened speculatively")
			}
			awaitWireGuard(t, tunnel, env.server.tun)
		})
	}
}

func TestEarlyReadyConditions(t *testing.T) {
	saved, optimistic := tcpTermSpeculative.Load(), tcpTermOptimistic.Load()
	t.Cleanup(func() { SetSpeculativeFirstFlight(saved); SetTCPTermOptimistic(optimistic) })
	SetSpeculativeFirstFlight(true)
	SetTCPTermOptimistic(true)
	good := Config{HTTPS3: true, TCPTermination: true, Mode: ModeStandard, RelayGrantedSpeculative: true,
		CertificatePin: make([]byte, 32)}
	quicFirst := []Carrier{CarrierHTTPS3, CarrierTCP}
	if !earlyReady(good, quicFirst, true) {
		t.Fatal("the full set of conditions does not arm the early return")
	}
	for name, c := range map[string]struct {
		change     func(*Config)
		carriers   []Carrier
		coalescing bool
	}{
		"高安全":            {func(c *Config) { c.Mode = ModeHighSecurity }, quicFirst, true},
		"智能":             {func(c *Config) { c.Mode = ModeSmart }, quicFirst, true},
		"post-quantum":   {func(c *Config) { c.PQPresharedKeyRotation = true }, quicFirst, true},
		"TCP first":      {func(*Config) {}, []Carrier{CarrierTCP, CarrierHTTPS3}, true},
		"no coalescing":  {func(*Config) {}, quicFirst, false},
		"raw UDP":        {func(c *Config) { c.HTTPS3 = false }, []Carrier{CarrierUDP}, true},
		"no termination": {func(c *Config) { c.TCPTermination = false }, quicFirst, true},
		"no app bit":     {func(c *Config) { c.RelayGrantedSpeculative = false }, quicFirst, true},
		"no pin":         {func(c *Config) { c.CertificatePin = nil }, quicFirst, true},
	} {
		cfg := good
		c.change(&cfg)
		if earlyReady(cfg, c.carriers, c.coalescing) {
			t.Errorf("%s: the early return is armed", name)
		}
	}
	SetSpeculativeFirstFlight(false)
	if earlyReady(good, quicFirst, true) {
		t.Fatal("armed with the switch off")
	}
}

// awaitWireGuard checks that WireGuard carries a non-TCP packet from the device to the server (the device's stack
// owns the tunnel's read side in these tests, so only this direction is checked here).
func awaitWireGuard(t *testing.T, tunnel *Tunnel, server *memoryTUN) {
	t.Helper()
	up := makeTestPacket("192.0.2.2", "198.51.100.8", 1280)
	deadline := time.After(20 * time.Second)
	retry := time.NewTicker(200 * time.Millisecond)
	defer retry.Stop()
	_ = tunnel.WritePacket(up)
	for {
		select {
		case got := <-server.egress:
			if bytes.Equal(got, up) {
				return
			}
		case <-retry.C:
			_ = tunnel.WritePacket(up)
		case <-deadline:
			t.Fatal("WireGuard carried no packet to the server")
		}
	}
}

// awaitReset reads conn until it fails, and fails the test if it does not within the bound: a flow whose
// speculation was refused is reset, never left hanging.
func awaitReset(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = conn.Write([]byte("ping\n"))
	if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
		t.Fatal("a refused speculative flow carried data")
	} else if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Fatalf("a refused speculative flow hung: %v", err)
	}
}

// awaitResetOrClosed is awaitReset for a flow whose tunnel has closed: a timeout within wait is accepted (nothing
// carries the reset any more), data never is.
func awaitResetOrClosed(t *testing.T, conn net.Conn, wait time.Duration) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(wait))
	_, _ = conn.Write([]byte("ping\n"))
	if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
		t.Fatal("a refused speculative flow carried data")
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// awaitSYN waits for a TCP SYN to destination to come out of the WireGuard server: the flow rode WireGuard.
func awaitSYN(t *testing.T, server *memoryTUN, destination netip.AddrPort) {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case packet := <-server.egress:
			if key, syn, ok := parseTCP(packet); ok && syn && key.dst == destination {
				return
			}
		case <-deadline:
			t.Fatalf("no SYN to %v came through WireGuard", destination)
		}
	}
}

// The app's bit is stale: the relay no longer grants trm (-tcp-termination turned off). The 200 comes back without
// it, the flow opened speculatively is reset once, and the tunnel is otherwise whole: later SYNs ride WireGuard.
func TestSpeculativeFirstFlightRefusedByGrant(t *testing.T) {
	env := specStart(t, 0)
	echo := specEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	opens := SpeculativeOpens()
	tunnel := specOpen(t, ctx, env.cfg)
	if tunnel.Carrier() != "" {
		t.Fatal("not an early return")
	}
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if SpeculativeOpens() == opens {
		t.Fatal("the flow did not open speculatively")
	}
	awaitReset(t, conn)
	awaitCarrier(t, tunnel)
	if tunnel.RelayGranted().Has(cuventransport.NegTrm) {
		t.Fatal("trm granted by a relay that does not offer it")
	}
	if tunnel.mgr.trm.granted() != nil || tunnel.mgr.trm.speculating() != nil {
		t.Fatal("TCP-TERM still terminates after the refusal")
	}
	// A later connection is WireGuard's from its SYN on (a SYN from the address the WireGuard server routes).
	syn := tcpPacket4(0x02)
	binary.BigEndian.PutUint16(syn[2:4], uint16(len(syn)))
	syn[8] = 64
	copy(syn[12:16], []byte{192, 0, 2, 2})
	syn[32] = 5 << 4
	if err := tunnel.WritePacket(syn); err != nil {
		t.Fatal(err)
	}
	awaitSYN(t, env.server.tun, netip.MustParseAddrPort("192.0.2.7:443"))
	if got := SpeculativeOpens() - opens; got != 1 {
		t.Fatalf("%d speculative opens, want 1", got)
	}
	awaitWireGuard(t, tunnel, env.server.tun)
}

// An old relay (trm, no spc), with the race lost: the speculative stream reaches it before any session exists and
// gets the decoy's answer. The open does not hang: the flow's first read fails (a reset), the speculation ends, a new
// SYN is no longer terminated, and the carrier the connection becomes terminates no TCP either (its later flows
// ride WireGuard, as after carrier.trmRefused).
func TestSpeculativeStreamRefusedByDecoy(t *testing.T) {
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm))
	env.quic.delay.Store(0)
	echo := trmEcho(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	term := newTCPTerm(env.cfg, &carrierManager{}, newMemoryTUN(1280), env.relayKey, 1280)
	opts := fastResumeOptions(env, NewSessionCaches())
	opts.client = term.features(cuventransport.ClientFeatures{Negotiates: true})
	opts.trm = term.wanted
	if !opts.client.Bits.Has(cuventransport.NegSpc) {
		t.Fatal("spc not asked for with the switch on")
	}
	pending, err := dialHTTPS3(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pending.abandon)
	spec := term.speculate(pending)
	if spec == nil || term.speculating() != spec || !term.mayTerminate() {
		t.Fatal("the speculative link was not armed")
	}
	// The stream goes out before the CONNECT-UDP request exists at all: the relay has no session for it.
	conn, err := term.openTCP(ctx, echo)
	if err != nil {
		t.Fatalf("speculative open: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errTCPTermRefused) {
		t.Fatalf("read on a stream the decoy answered: %v, want errTCPTermRefused", err)
	}
	if term.speculating() != nil || term.mayTerminate() || term.route(tcpPacket4(0x02)) {
		t.Fatal("TCP-TERM still speculates after a decoy answer")
	}
	// The connection is still good for the carrier request, and the carrier inherits the refusal.
	conn2, _, err := pending.authorize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	carrier := conn2.(*https3Carrier)
	if !carrier.relayFeatures().Granted(cuventransport.NegTrm) {
		t.Fatal("the old relay did not grant trm")
	}
	spec.resolve(carrier)
	if !carrier.trmRefused.Load() {
		t.Fatal("the carrier did not inherit the speculation's refusal")
	}
}

// A failure of the opening's background part after the early return closes the tunnel as any later failure does:
// Done is closed, the reason is kept, the flow opened speculatively ends, and nothing was sent outside the tunnel
// (the WireGuard server saw no packet: none could be sent without a carrier).
func TestSpeculativeFirstFlightFailsClosed(t *testing.T) {
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	echo := specEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	// The relay's answer is still a round trip away: the path dies now.
	env.quic.blocked.Store(true)
	if tunnel.Carrier() != "" {
		t.Fatal("not an early return")
	}
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A packet for WireGuard meanwhile: staged, never sent in clear.
	_ = tunnel.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 1280))
	select {
	case <-tunnel.Done():
	case <-time.After(startupTimeout + 10*time.Second):
		t.Fatal("the tunnel stayed open after its opening failed")
	}
	if tunnel.failed() == nil {
		t.Fatal("the failed opening left no reason")
	}
	if tunnel.Carrier() != "" {
		t.Fatal("a carrier was installed")
	}
	// The flow never carries data. Its reset is queued toward the device as the opening fails, but the failed
	// tunnel also closes its device side, and a reset still queued then never reaches this test's device; the OS
	// resets every socket on the tunnel's interface when the extension stops, so either outcome ends the flow.
	awaitResetOrClosed(t, conn, 3*time.Second)
	select {
	case packet := <-env.server.tun.egress:
		t.Fatalf("the WireGuard server received a %d-byte packet", len(packet))
	default:
	}
	if err := tunnel.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 1280)); err == nil {
		// Accepted by a closed device's queue at most; nothing can carry it.
		select {
		case <-env.server.tun.egress:
			t.Fatal("a packet left a closed tunnel")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Closing the tunnel during the background part ends it: no goroutine keeps dialling for a closed tunnel.
func TestSpeculativeFirstFlightCloseWhileOpening(t *testing.T) {
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	if tunnel.Carrier() != "" {
		t.Fatal("not an early return")
	}
	tunnel.Close()
	select {
	case <-tunnel.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done not closed after Close")
	}
	deadline := time.Now().Add(10 * time.Second)
	for !tunnel.mgr.trm.firstDone.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the opening kept running after Close")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if tunnel.Carrier() != "" {
		t.Fatal("a carrier was installed on a closed tunnel")
	}
}
