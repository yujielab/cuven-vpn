package wg

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Integration tests (SPEC4 §9.2): the carrier manager, both carriers, the
// relay hub and traffic obfuscation together, in process. Each test runs a
// relay that serves HTTP/3 and the TCP carrier on one port number, as
// cuven-wg-relay does, with a WireGuard server behind it. QUIC reaches the
// relay through a forwarder that can blackhole it.

const (
	// itestClient is the client's tunnel address; startWireGuardServer
	// allows it.
	itestClient = "192.0.2.2"
	// itestServer is an address behind the WireGuard server.
	itestServer   = "198.51.100.8"
	itestEchoPort = 7
	// itestNumbered is the size of the numbered packets of itestTraffic.
	itestNumbered = 128
	// itestOneWayDelay is the forwarder's delay in each direction when a
	// test asks for one.
	itestOneWayDelay = 10 * time.Millisecond
)

// 1. HTTPS/3 at 强 with the neural shaper: a relay that grants level 2 sends
// downstream cover, and the obfuscation owns the keepalives.
func TestIntegrationStrongCover(t *testing.T) {
	// Both ends skip cover while the path is congested (SPEC4 §7.2,
	// cover.Congested). Bare loopback, whose RTT jitter is large relative to
	// its few-hundred-microsecond RTT, must not count as congested; a path
	// with a realistic RTT must not either.
	for _, delay := range []time.Duration{0, itestOneWayDelay} {
		t.Run(fmt.Sprintf("one-way delay %v", delay), func(t *testing.T) {
			itestStrongCover(t, delay)
		})
	}
}

func itestStrongCover(t *testing.T, delay time.Duration) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	env.quic.delay.Store(int64(delay))
	neural, err := shaping.NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	cfg := env.cfg
	cfg.Obfuscation = cover.Strong
	cfg.SizePolicy = neural
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())

	t.Run("ping", func(t *testing.T) {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	})
	app, _ := itestConnect(t, env, client)
	t.Run("inner TCP", func(t *testing.T) {
		itestEcho(t, ctx, app.dial(t, ctx), 256<<10)
	})
	t.Run("carrier", func(t *testing.T) {
		if carrier := client.Carrier(); carrier != "https3" {
			t.Fatalf("carrier %q, want https3", carrier)
		}
	})
	t.Run("relay granted level 2", func(t *testing.T) {
		if level := client.RelayCoverLevel(); level != cover.Strong {
			t.Fatalf("relay granted %d", level)
		}
	})
	t.Run("cover received", func(t *testing.T) {
		itestWait(t, 15*time.Second, "cover from the relay", func() bool {
			return client.Counters().CoverBytesReceived > 0
		})
	})
	t.Run("keepalives owned by the obfuscation", func(t *testing.T) {
		if interval := itestKeepalive(t, client.device); interval != "0" {
			t.Fatalf("persistent_keepalive_interval=%s, want 0", interval)
		}
	})
	t.Run("neural shaper", func(t *testing.T) {
		if n := neural.Fallbacks(); n != 0 {
			t.Fatalf("the neural shaper fell back %d times", n)
		}
	})
	itestOpenUntilEnd(t, client)
}

// 2. The same client against a relay that grants no cover still works.
func TestIntegrationRelayWithoutCover(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 0})
	neural, err := shaping.NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	cfg := env.cfg
	cfg.Obfuscation = cover.Strong
	cfg.SizePolicy = neural
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())

	t.Run("ping", func(t *testing.T) {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	})
	app, _ := itestConnect(t, env, client)
	t.Run("inner TCP", func(t *testing.T) {
		itestEcho(t, ctx, app.dial(t, ctx), 64<<10)
	})
	t.Run("relay granted level 0", func(t *testing.T) {
		if level := client.RelayCoverLevel(); level != cover.Off {
			t.Fatalf("relay granted %d", level)
		}
		if received := client.Counters().CoverBytesReceived; received != 0 {
			t.Fatalf("%d cover bytes from a relay that grants none", received)
		}
	})
	t.Run("neural shaper", func(t *testing.T) {
		if n := neural.Fallbacks(); n != 0 {
			t.Fatalf("the neural shaper fell back %d times", n)
		}
	})
	itestOpenUntilEnd(t, client)
}

// 3. The TCP carrier at 平衡: alone, and as the fallback when QUIC is
// blackholed, with the upgrade back to HTTPS/3 once QUIC works again.
func TestIntegrationTCPFallback(t *testing.T) {
	t.Run("TCP only", func(t *testing.T) {
		env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
		cfg := env.cfg
		cfg.Obfuscation = cover.Balanced
		cfg.Carriers = []Carrier{CarrierTCP}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		client := itestOpen(t, ctx, cfg, itestHealth())
		if carrier := client.Carrier(); carrier != "tcp" {
			t.Fatalf("carrier %q, want tcp", carrier)
		}
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		app, _ := itestConnect(t, env, client)
		itestEcho(t, ctx, app.dial(t, ctx), 128<<10)
		if level := client.RelayCoverLevel(); level != cover.Balanced {
			t.Fatalf("relay granted %d over TCP, want 1", level)
		}
		if _, _, _, _, ok := client.WireStats(); !ok {
			t.Fatal("no wire statistics on the TCP carrier")
		}
		if counters := client.Counters(); counters.CarrierFallbacks != 0 || counters.CarrierReconnects != 0 {
			t.Fatalf("counters %+v", counters)
		}
		itestOpenUntilEnd(t, client)
	})

	t.Run("QUIC blackholed", func(t *testing.T) {
		env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
		cfg := env.cfg
		cfg.Obfuscation = cover.Balanced
		health := itestHealth()
		health.upgradeAfter = time.Second
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		client := itestOpen(t, ctx, cfg, health)
		if carrier := client.Carrier(); carrier != "https3" {
			t.Fatalf("carrier %q before the blackhole, want https3", carrier)
		}
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		app, server := itestConnect(t, env, client)
		conn := app.dial(t, ctx)
		itestEcho(t, ctx, conn, 16<<10)
		// Traffic arms the watchdog.
		traffic := itestStartTraffic(t, client, env.server.tun, app, server)

		env.quic.blocked.Store(true)
		itestWait(t, 20*time.Second, "the TCP carrier", func() bool { return client.Carrier() == "tcp" })
		if counters := client.Counters(); counters.CarrierFallbacks != 1 || counters.CarrierReconnects != 1 {
			t.Fatalf("after the fallback: counters %+v", counters)
		}
		// The inner TCP connection survives the carrier swap.
		itestEcho(t, ctx, conn, 16<<10)

		env.quic.blocked.Store(false)
		itestWait(t, 40*time.Second, "the upgrade back to HTTPS/3", func() bool { return client.Carrier() == "https3" })
		itestEcho(t, ctx, conn, 16<<10)
		up, down := traffic.finish()
		if up.received == 0 || down.received == 0 {
			t.Fatalf("numbered packets: %d up, %d down", up.received, down.received)
		}
		if counters := client.Counters(); counters.CarrierFallbacks != 1 {
			t.Fatalf("after the upgrade: counters %+v", counters)
		}
		itestOpenUntilEnd(t, client)
	})
}

// The relay's experimental BBR sender (HTTPS3Options.BBRCongestionControl,
// the local quic-go's congestion/bbr) carries the tunnel both ways.
func TestIntegrationRelayBBR(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{BBRCongestionControl: true})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, env.cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	app, _ := itestConnect(t, env, client)
	itestEcho(t, ctx, app.dial(t, ctx), 1<<20)
	itestOpenUntilEnd(t, client)
}

// 4. 强 plus a forced carrier swap while traffic flows (C T6): packets keep
// their order in both directions, nothing written to the dead carrier arrives
// late on the new one, the inner TCP stream arrives intact and the tunnel
// stays open.
func TestIntegrationSwapKeepsOrder(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	cfg := env.cfg
	cfg.Obfuscation = cover.Strong
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	app, server := itestConnect(t, env, client)
	conn := app.dial(t, ctx)
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	stop := make(chan struct{})
	stream := make(chan error, 1)
	go func() { stream <- itestStream(conn, stop) }()
	traffic := itestStartTraffic(t, client, env.server.tun, app, server)

	time.Sleep(time.Second)
	before, _ := traffic.up.snapshot()
	// The old QUIC carrier goes silent: the delay line and the writers move
	// to the TCP carrier while packets are being sent.
	env.quic.blocked.Store(true)
	itestWait(t, 20*time.Second, "the swap to TCP", func() bool { return client.Carrier() == "tcp" })
	swapped, _ := traffic.up.snapshot()
	swappedAt := time.Now()
	time.Sleep(2 * time.Second)
	close(stop)
	sending := time.Since(swappedAt)
	up, down := traffic.finish()
	if err := <-stream; err != nil {
		t.Fatalf("inner TCP stream: %v", err)
	}
	t.Logf("numbered packets: %d up (%d before the blackhole, %d at the swap), %d down",
		up.received, before, swapped, down.received)
	if up.reordered != 0 || down.reordered != 0 {
		t.Fatalf("reordered packets: %d up, %d down", up.reordered, down.reordered)
	}
	if up.received <= swapped || down.received == 0 {
		t.Fatal("no numbered packets after the swap")
	}
	// A numbered packet leaves every 10 ms at most. Beyond those sent since
	// the swap, only the few the delay line held may arrive after it, not a
	// backlog from the blackhole.
	if late := up.received - swapped - int(sending/(10*time.Millisecond)) - 1; late > 25 {
		t.Fatalf("%d numbered packets from before the swap arrived after it", late)
	}
	if n := client.Counters().CarrierReconnects; n != 1 {
		t.Fatalf("%d carrier reconnects, want 1", n)
	}
	itestOpenUntilEnd(t, client)
}

// 5. After an in-core reconnect the new carrier takes over the relay session
// of the old one, which the relay can no longer reach: the relay's session
// slots return to one session for the tunnel within 3 s.
func TestIntegrationTakeoverAfterReconnect(t *testing.T) {
	// Two slots: the tunnel's session and the new carrier's, until the
	// takeover frees the first.
	env := itestStart(t, cuventransport.RelayConfig{MaxPeers: 2}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	cfg := env.cfg
	cfg.Obfuscation = cover.Balanced
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)

	// A slot probe sees a full relay.
	first, err := env.claimSlot(ctx)
	if err != nil {
		t.Fatalf("no free slot next to one session: %v", err)
	}
	if second, err := env.claimSlot(ctx); err == nil {
		second.Close()
		first.Close()
		t.Fatal("a relay with two sessions had a third slot")
	}
	first.Close()
	itestWait(t, 3*time.Second, "the probe's slot to be released", env.hasFreeSlot(ctx))

	app, server := itestConnect(t, env, client)
	traffic := itestStartTraffic(t, client, env.server.tun, app, server)
	env.quic.blocked.Store(true)
	itestWait(t, 20*time.Second, "the reconnect over TCP", func() bool { return client.Carrier() == "tcp" })
	swapped := time.Now()
	itestWait(t, 3*time.Second, "the takeover of the old session", env.hasFreeSlot(ctx))
	t.Logf("one session left %v after the swap", time.Since(swapped).Round(time.Millisecond))
	up, _ := traffic.finish()
	if up.received == 0 {
		t.Fatal("no numbered packets reached the server")
	}
	if n := client.Counters().CarrierReconnects; n != 1 {
		t.Fatalf("%d carrier reconnects, want 1", n)
	}
	itestOpenUntilEnd(t, client)
}

// itestEnv is a relay serving HTTP/3 and the TCP carrier on one port number,
// a WireGuard server behind it and a client configuration for them.
type itestEnv struct {
	server   *testServer
	relayKey []byte
	roots    *x509.CertPool
	// endpoint is the relay's address: TCP goes to the relay, UDP to the
	// forwarder in front of it.
	endpoint netip.AddrPort
	quic     *itestForwarder
	cfg      Config
	// pin is the SHA-256 of the relay's leaf certificate (Config.CertificatePin's form).
	pin []byte
	// leaf is the relay's leaf certificate (DER).
	leaf []byte
}

// itestStart starts the WireGuard server and the relay. relay and opts are
// passed to ServeHTTPSRelay with the key, the upstream and a per-IP limit
// that the loopback tests do not reach filled in.
func itestStart(t *testing.T, relay cuventransport.RelayConfig, opts cuventransport.HTTPS3Options) *itestEnv {
	t.Helper()
	clientKey, serverKey := newWireGuardKey(t), newWireGuardKey(t)
	psk := randomSharedKey(t)
	env := &itestEnv{
		server:   startWireGuardServer(t, serverKey, clientKey.PublicKey(), psk),
		relayKey: randomSharedKey(t),
	}
	serverTLS, roots, leaf := newTLSConfig(t, testServerName)
	env.roots = roots
	digest := sha256.Sum256(leaf)
	env.pin = digest[:]
	env.leaf = leaf
	relayUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	front, listener := itestListenPair(t)
	env.endpoint = listener.Addr().(*net.TCPAddr).AddrPort()
	env.quic = itestForward(t, front, relayUDP.LocalAddr().(*net.UDPAddr).AddrPort())

	relay.Key, relay.Upstream = env.relayKey, env.server.addr
	if relay.MaxPeersPerIP == 0 {
		relay.MaxPeersPerIP = 64
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	// CUVEN_H2LITE_RELAY=1 runs the relay's TCP port on h2lite's server (X3's interop oracle).
	opts.H2liteRelay = opts.H2liteRelay || os.Getenv("CUVEN_H2LITE_RELAY") == "1"
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, relayUDP, listener, serverTLS, serverTLS, relay, opts)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("relay stopped with error: %v", err)
		}
	})
	env.cfg = Config{
		Endpoint:      env.endpoint.String(),
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:  base64.StdEncoding.EncodeToString(psk),
		TransportKey:  base64.StdEncoding.EncodeToString(env.relayKey),
		HTTPS3:        true,
		ServerName:    testServerName,
		RootCAs:       roots,
	}
	return env
}

// itestListenPair binds a UDP socket and a TCP listener on the same loopback
// port number.
func itestListenPair(t *testing.T) (*net.UDPConn, net.Listener) {
	t.Helper()
	for range 20 {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			return udp, listener
		}
		udp.Close()
	}
	t.Fatal("no loopback port is free for both UDP and TCP")
	return nil, nil
}

// claimSlot authorizes a TCP carrier stream without a session ID, so it takes
// nothing over. It succeeds only while the relay has a free session slot.
func (env *itestEnv) claimSlot(ctx context.Context) (*tcpCarrier, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	carrier, err := dialTCPCarrier(ctx, tcpDialOptions{
		endpoint:   env.endpoint,
		authority:  env.cfg.Endpoint,
		serverName: testServerName,
		roots:      env.roots,
		relayKey:   env.relayKey,
	})
	if err != nil {
		return nil, err
	}
	if _, err := carrier.authorize(ctx); err != nil {
		carrier.Close()
		return nil, err
	}
	return carrier, nil
}

// hasFreeSlot returns a condition for itestWait that claims a free slot and
// releases it at once.
func (env *itestEnv) hasFreeSlot(ctx context.Context) func() bool {
	return func() bool {
		carrier, err := env.claimSlot(ctx)
		if err != nil {
			return false
		}
		carrier.Close()
		return true
	}
}

// itestForwarder relays UDP between clients and the relay, one upstream
// socket per client address, so the relay sees QUIC migrations. While
// blocked it drops every datagram in both directions. With a delay it holds
// every datagram that long, in order.
type itestForwarder struct {
	front   *net.UDPConn
	relay   *net.UDPAddr
	blocked atomic.Bool
	delay   atomic.Int64 // time.Duration in each direction; 0 forwards at once.
	mtu     atomic.Int64 // drops UDP payloads larger than this in each direction; 0 drops none.
	loss    atomic.Int64 // drops this many datagrams per million at random, in each direction (LOSSY-1's test)
	// rate, with a delay, serializes each direction at this many bits per second (0: no limit; the warm-connect
	// copy's page check). free is when each direction's link is next free, guarded by mu.
	rate atomic.Int64
	free [2]time.Time
	paced [2]chan itestDelayed // each direction's own queue under a rate, so one does not wait behind the other
	// observe, when set, sees each datagram the forwarder accepts as it arrives: its direction and size.
	observe atomic.Pointer[func(up bool, size int)]
	delayed chan itestDelayed
	done    chan struct{}
	mu      sync.Mutex
	flows   map[netip.AddrPort]*net.UDPConn
	closed  bool
	workers sync.WaitGroup
}

// itestDelayed is a datagram the forwarder holds until at.
type itestDelayed struct {
	at     time.Time
	packet []byte
	write  func([]byte)
}

func itestForward(t *testing.T, front *net.UDPConn, relay netip.AddrPort) *itestForwarder {
	t.Helper()
	f := &itestForwarder{
		front:   front,
		relay:   net.UDPAddrFromAddrPort(relay),
		delayed: make(chan itestDelayed, 4096),
		paced:   [2]chan itestDelayed{make(chan itestDelayed, 4096), make(chan itestDelayed, 4096)},
		done:    make(chan struct{}),
		flows:   make(map[netip.AddrPort]*net.UDPConn),
	}
	f.workers.Go(f.run)
	f.workers.Go(func() { f.runQueue(f.delayed) })
	f.workers.Go(func() { f.runQueue(f.paced[0]) })
	f.workers.Go(func() { f.runQueue(f.paced[1]) })
	t.Cleanup(f.close)
	return f
}

// sendDir is send in direction dir (0 up, 1 down): with a rate, the packet leaves once the direction's link has
// serialized the packets before it, then takes the delay (the delay queue stays in order: departures only grow).
func (f *itestForwarder) sendDir(dir int, packet []byte, write func([]byte)) {
	rate := f.rate.Load()
	if rate <= 0 || f.delay.Load() <= 0 {
		f.send(packet, write)
		return
	}
	if loss := f.loss.Load(); loss > 0 && mrand.Int64N(1_000_000) < loss {
		return
	}
	f.mu.Lock()
	now := time.Now()
	start := now
	if f.free[dir].After(now) {
		start = f.free[dir]
	}
	f.free[dir] = start.Add(time.Duration(int64(len(packet)+28) * 8 * int64(time.Second) / rate))
	at := f.free[dir].Add(time.Duration(f.delay.Load()))
	f.mu.Unlock()
	select {
	case f.paced[dir] <- itestDelayed{at: at, packet: slices.Clone(packet), write: write}:
	default:
	}
}

// send writes packet now, or after the delay; a full delay queue drops it.
func (f *itestForwarder) send(packet []byte, write func([]byte)) {
	if loss := f.loss.Load(); loss > 0 && mrand.Int64N(1_000_000) < loss {
		return
	}
	delay := time.Duration(f.delay.Load())
	if delay <= 0 {
		write(packet)
		return
	}
	select {
	case f.delayed <- itestDelayed{at: time.Now().Add(delay), packet: slices.Clone(packet), write: write}:
	default:
	}
}

func (f *itestForwarder) runQueue(queue chan itestDelayed) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var d itestDelayed
		select {
		case <-f.done:
			return
		case d = <-queue:
		}
		if wait := time.Until(d.at); wait > 0 {
			timer.Reset(wait)
			select {
			case <-f.done:
				return
			case <-timer.C:
			}
		}
		d.write(d.packet)
	}
}

func (f *itestForwarder) run() {
	buf := make([]byte, 64<<10)
	for {
		n, client, err := f.front.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil || f.blocked.Load() || f.tooLarge(n) {
			continue
		}
		if observe := f.observe.Load(); observe != nil {
			(*observe)(true, n)
		}
		if upstream := f.flow(client); upstream != nil {
			f.sendDir(0, buf[:n], func(packet []byte) { _, _ = upstream.Write(packet) })
		}
	}
}

func (f *itestForwarder) flow(client netip.AddrPort) *net.UDPConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	if upstream, ok := f.flows[client]; ok {
		return upstream
	}
	upstream, err := net.DialUDP("udp4", nil, f.relay)
	if err != nil {
		return nil
	}
	f.flows[client] = upstream
	f.workers.Go(func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := upstream.Read(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil || f.blocked.Load() || f.tooLarge(n) {
				continue
			}
			if observe := f.observe.Load(); observe != nil {
				(*observe)(false, n)
			}
			f.sendDir(1, buf[:n], func(packet []byte) { _, _ = f.front.WriteToUDPAddrPort(packet, client) })
		}
	})
	return upstream
}

func (f *itestForwarder) tooLarge(n int) bool {
	mtu := f.mtu.Load()
	return mtu > 0 && int64(n) > mtu
}

func (f *itestForwarder) close() {
	f.mu.Lock()
	f.closed = true
	close(f.done)
	f.front.Close()
	for _, upstream := range f.flows {
		upstream.Close()
	}
	f.mu.Unlock()
	f.workers.Wait()
}

// itestHealth keeps the periodic health probes out of the way, as the
// failover tests do.
func itestHealth() healthConfig {
	health := defaultHealth
	health.minInterval, health.maxInterval = time.Hour, time.Hour
	return health
}

func itestOpen(t *testing.T, ctx context.Context, cfg Config, health healthConfig) *Tunnel {
	t.Helper()
	client, err := open(ctx, cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// itestOpenUntilEnd fails the test if the tunnel closed by itself.
func itestOpenUntilEnd(t *testing.T, client *Tunnel) {
	t.Helper()
	select {
	case <-client.Done():
		t.Fatalf("the tunnel closed: %v", client.failed())
	default:
	}
}

func itestWait(t *testing.T, limit time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("no %s within %v", what, limit)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// itestKeepalive returns the peer's persistent_keepalive_interval. The UAPI
// dump also holds the private key, so nothing else of it is kept or logged.
func itestKeepalive(t *testing.T, dev *device.Device) string {
	t.Helper()
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(state) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "persistent_keepalive_interval="); ok {
			return value
		}
	}
	return ""
}

// itestPeer is a gVisor TCP/IP stack on one end of the tunnel. TCP packets
// go to the stack; every other packet goes to raw.
type itestPeer struct {
	stack *stack.Stack
	nic   tcpip.NICID
	raw   chan []byte
}

func itestNewPeer(t *testing.T, address netip.Addr, send func([]byte) error, receive func(context.Context) ([]byte, error)) *itestPeer {
	t.Helper()
	network := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	// gVisor's RACK loss recovery stalls after a retransmission timeout that
	// lost the whole window, as a blackhole does: it then resends a segment
	// or two per timeout, and RTT samples that span the outage stretch the
	// timeout to seconds. Classic SACK recovery resends the window at once,
	// so the inner TCP measures the tunnel rather than that stall.
	recovery := tcpip.TCPRecovery(0)
	if err := network.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		t.Fatalf("TCP loss recovery: %v", err)
	}
	link := channel.New(512, 1280, "")
	ctx, cancel := context.WithCancel(context.Background())
	var pumps sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		pumps.Wait()
		link.Close()
		network.Destroy()
	})
	p := &itestPeer{stack: network, nic: network.NextNICID(), raw: make(chan []byte, 1024)}
	if err := network.CreateNIC(p.nic, link); err != nil {
		t.Fatalf("create NIC: %v", err)
	}
	if err := network.AddProtocolAddress(p.nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(address.AsSlice()), PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add address: %v", err)
	}
	network.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: p.nic}})
	pumps.Go(func() {
		for ctx.Err() == nil {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			_ = send(view.AsSlice())
			view.Release()
			packet.DecRef()
		}
	})
	pumps.Go(func() {
		for {
			data, err := receive(ctx)
			if err != nil {
				return
			}
			if len(data) < header.IPv4MinimumSize || data[0]>>4 != 4 || data[9] != byte(header.TCPProtocolNumber) {
				select {
				case p.raw <- data:
				default:
				}
				continue
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(ipv4.ProtocolNumber, packet)
			packet.DecRef()
		}
	})
	return p
}

// itestConnect attaches a stack to each end of the tunnel and serves a TCP
// echo behind the WireGuard server. Packets the tests inject or expect
// directly must be sent before it.
func itestConnect(t *testing.T, env *itestEnv, client *Tunnel) (app, server *itestPeer) {
	t.Helper()
	app = itestNewPeer(t, netip.MustParseAddr(itestClient), client.WritePacket, client.ReadPacket)
	server = itestNewPeer(t, netip.MustParseAddr(itestServer), env.server.tun.inject, func(ctx context.Context) ([]byte, error) {
		select {
		case packet := <-env.server.tun.egress:
			return packet, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	listener, err := gonet.ListenTCP(server.stack, tcpip.FullAddress{
		NIC: server.nic, Addr: tcpip.AddrFromSlice(netip.MustParseAddr(itestServer).AsSlice()), Port: itestEchoPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("listen behind the WireGuard server: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				_ = conn.(*gonet.TCPConn).CloseWrite()
			}()
		}
	}()
	return app, server
}

// dial opens a TCP connection through the tunnel to the echo server.
func (p *itestPeer) dial(t *testing.T, ctx context.Context) *gonet.TCPConn {
	t.Helper()
	dialing, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := gonet.DialTCPWithBind(dialing, p.stack, tcpip.FullAddress{}, tcpip.FullAddress{
		NIC: p.nic, Addr: tcpip.AddrFromSlice(netip.MustParseAddr(itestServer).AsSlice()), Port: itestEchoPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("TCP through the tunnel: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// itestEcho sends size bytes through the echo connection and checks the
// answer.
func itestEcho(t *testing.T, ctx context.Context, conn *gonet.TCPConn, size int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	_ = conn.SetDeadline(deadline)
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i % 253)
	}
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(want)
		written <- err
	}()
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TCP echo through the tunnel: %v", err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("TCP echo differs at byte %d", i)
		}
	}
}

// itestStream writes a counting byte stream to the echo connection every
// 20 ms until stop closes, then half-closes it. It returns an error unless the
// echo returned every byte, in order.
func itestStream(conn *gonet.TCPConn, stop <-chan struct{}) error {
	written := make(chan int64, 1)
	go func() {
		var offset int64
		chunk := make([]byte, 4096)
		defer func() {
			_ = conn.CloseWrite()
			written <- offset
		}()
		for {
			select {
			case <-stop:
				return
			default:
			}
			for i := range chunk {
				chunk[i] = byte((offset + int64(i)) % 251)
			}
			n, err := conn.Write(chunk)
			offset += int64(n)
			if err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	var read int64
	buf := make([]byte, 32<<10)
	for {
		n, err := conn.Read(buf)
		for i := range n {
			if buf[i] != byte((read+int64(i))%251) {
				return fmt.Errorf("byte %d differs", read+int64(i))
			}
		}
		read += int64(n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read after %d bytes: %w", read, err)
		}
	}
	if total := <-written; read != total {
		return fmt.Errorf("echoed %d of %d bytes", read, total)
	}
	return nil
}

// itestTraffic sends numbered packets both ways every 10 ms and records the
// order in which they arrive.
type itestTraffic struct {
	stop     chan struct{}
	quit     chan struct{}
	senders  sync.WaitGroup
	readers  sync.WaitGroup
	once     sync.Once
	up, down itestOrder
}

type itestOrder struct {
	mu        sync.Mutex
	last      uint64
	received  int
	reordered int
}

type itestCount struct{ received, reordered int }

func (o *itestOrder) note(sequence uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.received++
	if sequence <= o.last {
		o.reordered++
		return
	}
	o.last = sequence
}

func (o *itestOrder) snapshot() (received, reordered int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.received, o.reordered
}

func itestStartTraffic(t *testing.T, client *Tunnel, server *memoryTUN, app, behind *itestPeer) *itestTraffic {
	t.Helper()
	traffic := &itestTraffic{stop: make(chan struct{}), quit: make(chan struct{})}
	traffic.senders.Go(func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for sequence := uint64(1); ; sequence++ {
			select {
			case <-traffic.stop:
				return
			case <-tick.C:
			}
			_ = client.WritePacket(itestNumberedPacket(itestClient, itestServer, sequence))
			_ = server.inject(itestNumberedPacket(itestServer, itestClient, sequence))
		}
	})
	read := func(raw <-chan []byte, order *itestOrder) {
		for {
			select {
			case <-traffic.quit:
				return
			case packet := <-raw:
				if len(packet) == itestNumbered && packet[9] == 17 {
					order.note(binary.BigEndian.Uint64(packet[itestNumbered-8:]))
				}
			}
		}
	}
	traffic.readers.Go(func() { read(behind.raw, &traffic.up) })
	traffic.readers.Go(func() { read(app.raw, &traffic.down) })
	t.Cleanup(func() { traffic.once.Do(traffic.halt) })
	return traffic
}

func (traffic *itestTraffic) halt() {
	close(traffic.stop)
	traffic.senders.Wait()
	// Let the last packets arrive.
	time.Sleep(300 * time.Millisecond)
	close(traffic.quit)
	traffic.readers.Wait()
}

// finish stops the traffic and returns what each side received: up is
// client to server.
func (traffic *itestTraffic) finish() (up, down itestCount) {
	traffic.once.Do(traffic.halt)
	up.received, up.reordered = traffic.up.snapshot()
	down.received, down.reordered = traffic.down.snapshot()
	return up, down
}

// itestNumberedPacket is an IPv4 packet that carries sequence in its last
// 8 bytes.
func itestNumberedPacket(source, destination string, sequence uint64) []byte {
	packet := makeTestPacket(source, destination, itestNumbered)
	binary.BigEndian.PutUint64(packet[itestNumbered-8:], sequence)
	return packet
}
