package wg

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// The performance harness (BENCH7). Nothing here runs unless CUVEN_PERF=1,
// and nothing measures under -race:
//
//	CUVEN_PERF=1 go test ./wg -run '^TestPerf' -count=1 -timeout 0 -v
//
// CUVEN_PERF_OUT names a file that receives one JSON object per measurement,
// CUVEN_PERF_RUNS the repetitions of each scenario (default 3) and
// CUVEN_PERF_SECONDS the length of one measurement window (default per
// workload). perf_test.go lists the scenarios and the variables that select
// them.
//
// Everything runs in one process on loopback: the client tunnel, the relay,
// a wireguard-go server behind it and the traffic generators. Goroutines are
// labelled for pprof (label "role": client, relay, wgserver, netem, gvisor,
// harness), so a CPU profile can be split with -tagfocus or -tags.
const (
	perfEnvironment = "CUVEN_PERF"
	perfOutput      = "CUVEN_PERF_OUT"
	perfRunsEnv     = "CUVEN_PERF_RUNS"
	perfSecondsEnv  = "CUVEN_PERF_SECONDS"

	// perfProbeSize is the size of a latency probe, perfHeader the bytes a
	// harness packet needs: IPv4, UDP and the harness header.
	perfProbeSize = 128
	perfHeader    = 20 + 8 + 24
	perfProbeGap  = 10 * time.Millisecond
	// perfFloodSample is how often a flood packet's one-way delay is kept.
	perfFloodSample = 16

	perfKindFlood = 1
	perfKindProbe = 2
)

var (
	// perfPorts hands out the W2 server ports: a closed gVisor connection
	// keeps its port in TIME_WAIT, so every run listens on new ones.
	perfPorts      atomic.Uint32
	perfEpoch      = time.Now()
	perfClientAddr = netip.MustParseAddr(itestClient).As4()
	perfServerAddr = netip.MustParseAddr(itestServer).As4()
)

func perfRequire(t testing.TB) {
	t.Helper()
	if os.Getenv(perfEnvironment) != "1" {
		t.Skip("set " + perfEnvironment + "=1 to run the performance harness")
	}
	if perfRace {
		t.Skip("the performance harness does not measure under -race")
	}
}

func perfRuns() int {
	if n, err := strconv.Atoi(os.Getenv(perfRunsEnv)); err == nil && n > 0 {
		return n
	}
	return 3
}

// perfSeconds returns CUVEN_PERF_SECONDS or fallback.
func perfSeconds(fallback time.Duration) time.Duration {
	if s, err := strconv.ParseFloat(os.Getenv(perfSecondsEnv), 64); err == nil && s > 0 {
		return time.Duration(s * float64(time.Second))
	}
	return fallback
}

// perfRole runs f with the pprof label role=name; goroutines f starts
// inherit it.
func perfRole(name string, f func()) {
	pprof.Do(context.Background(), pprof.Labels("role", name), func(context.Context) { f() })
}

// perfGo starts f on a labelled goroutine of wg.
func perfGo(wg *sync.WaitGroup, role string, f func()) {
	wg.Go(func() { perfRole(role, f) })
}

// perfResult is one measurement; perfRecord logs it and appends it to the
// file CUVEN_PERF_OUT names.
type perfResult map[string]any

var perfOutMu sync.Mutex

func perfRecord(t *testing.T, r perfResult) {
	t.Helper()
	r["test"] = t.Name()
	line, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PERF %s", line)
	path := os.Getenv(perfOutput)
	if path == "" {
		return
	}
	perfOutMu.Lock()
	defer perfOutMu.Unlock()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func perfRound(v float64, digits int) float64 {
	scale := 1.0
	for range digits {
		scale *= 10
	}
	if v < 0 {
		return -float64(int64(-v*scale+0.5)) / scale
	}
	return float64(int64(v*scale+0.5)) / scale
}

func perfMs(d time.Duration) float64 { return perfRound(float64(d)/float64(time.Millisecond), 3) }

// perfDelta is after minus before, or 0 when a counter went backwards (quic-go's
// lost-packet count can).
func perfDelta(after, before uint64) uint64 {
	if after < before {
		return 0
	}
	return after - before
}

// ---- emulated path --------------------------------------------------------

// perfImpair is what one direction of the emulated path does to what it
// carries. The zero value forwards at once.
type perfImpair struct {
	// delay is the one-way delay. Go timers on Linux wake about 1 ms late
	// for short waits; the measured RTT is reported next to the nominal one.
	delay time.Duration
	// loss is the probability that a datagram is dropped, independently
	// of the others. The TCP proxy ignores it.
	loss float64
	// rate is a token-bucket rate limit in bits per second; 0 is unlimited.
	rate int
	// queue is how much the shaper holds, as time at rate. With 0 the limit
	// is a policer: a datagram without tokens is dropped. The TCP proxy
	// always holds (the sender blocks).
	queue time.Duration
	// burst is the bucket depth in bytes; 0 selects 16 KiB.
	burst int
}

// perfBucket is a token bucket of bytes.
type perfBucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
}

func newPerfBucket(bitsPerSecond, burst int) *perfBucket {
	if burst <= 0 {
		burst = 16 << 10
	}
	return &perfBucket{rate: float64(bitsPerSecond) / 8, burst: float64(burst), tokens: float64(burst), last: time.Now()}
}

func (b *perfBucket) refill(now time.Time) {
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
}

// reserve takes n bytes and returns how long the caller must wait first. A
// late wake-up is credited back by the next refill, up to the burst.
func (b *perfBucket) reserve(n int) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(time.Now())
	b.tokens -= float64(n)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / b.rate * float64(time.Second))
}

// take takes n bytes if the bucket holds them.
func (b *perfBucket) take(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(time.Now())
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// perfSleep sleeps for d unless it is too short for a timer to be worth it;
// the token bucket absorbs the difference.
func perfSleep(d time.Duration) {
	if d > 200*time.Microsecond {
		time.Sleep(d)
	}
}

type perfDatagram struct {
	at    time.Time
	data  []byte
	write func([]byte)
}

// perfPipe applies a perfImpair to datagrams in one direction: loss, then
// the rate limit, then the delay.
type perfPipe struct {
	cfg     perfImpair
	bucket  *perfBucket
	limit   int64 // shaper queue in bytes
	shaped  chan perfDatagram
	delayed chan perfDatagram
	done    chan struct{}
	queued  atomic.Int64

	rngMu sync.Mutex
	rng   *rand.Rand

	in, out, outBytes             atomic.Uint64
	lossDrops, queueDrops, spills atomic.Uint64
}

func newPerfPipe(cfg perfImpair, workers *sync.WaitGroup) *perfPipe {
	p := &perfPipe{
		cfg:  cfg,
		done: make(chan struct{}),
		rng:  rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())),
	}
	if cfg.rate > 0 {
		p.bucket = newPerfBucket(cfg.rate, cfg.burst)
		if cfg.queue > 0 {
			p.limit = max(int64(float64(cfg.rate)/8*cfg.queue.Seconds()), 3000)
			p.shaped = make(chan perfDatagram, 1<<16)
			perfGo(workers, "netem", p.shape)
		}
	}
	if cfg.delay > 0 {
		p.delayed = make(chan perfDatagram, 1<<16)
		perfGo(workers, "netem", p.delay)
	}
	return p
}

// send forwards packet through write, at once or later; write may run on
// another goroutine. packet is only valid during the call.
func (p *perfPipe) send(packet []byte, write func([]byte)) {
	p.in.Add(1)
	if p.cfg.loss > 0 {
		p.rngMu.Lock()
		drop := p.rng.Float64() < p.cfg.loss
		p.rngMu.Unlock()
		if drop {
			p.lossDrops.Add(1)
			return
		}
	}
	if p.bucket == nil {
		p.afterRate(packet, write, false)
		return
	}
	if p.shaped == nil {
		if !p.bucket.take(len(packet)) {
			p.queueDrops.Add(1)
			return
		}
		p.afterRate(packet, write, false)
		return
	}
	size := int64(len(packet))
	if p.queued.Load()+size > p.limit {
		p.queueDrops.Add(1)
		return
	}
	p.queued.Add(size)
	select {
	case p.shaped <- perfDatagram{data: slices.Clone(packet), write: write}:
	default:
		p.queued.Add(-size)
		p.spills.Add(1)
	}
}

func (p *perfPipe) shape() {
	for {
		select {
		case <-p.done:
			return
		case d := <-p.shaped:
			perfSleep(p.bucket.reserve(len(d.data)))
			p.queued.Add(-int64(len(d.data)))
			p.afterRate(d.data, d.write, true)
		}
	}
}

func (p *perfPipe) afterRate(packet []byte, write func([]byte), owned bool) {
	if p.delayed == nil {
		write(packet)
		p.out.Add(1)
		p.outBytes.Add(uint64(len(packet)))
		return
	}
	if !owned {
		packet = slices.Clone(packet)
	}
	select {
	case p.delayed <- perfDatagram{at: time.Now().Add(p.cfg.delay), data: packet, write: write}:
	default:
		p.spills.Add(1)
	}
}

// delay releases datagrams in order once their time has come; the delay is
// the same for all of them, so order and timing agree.
func (p *perfPipe) delay() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var d perfDatagram
		select {
		case <-p.done:
			return
		case d = <-p.delayed:
		}
		if wait := time.Until(d.at); wait > 200*time.Microsecond {
			timer.Reset(wait)
			select {
			case <-p.done:
				return
			case <-timer.C:
			}
		}
		d.write(d.data)
		p.out.Add(1)
		p.outBytes.Add(uint64(len(d.data)))
	}
}

func (p *perfPipe) close() { close(p.done) }

func (p *perfPipe) stats(prefix string, r perfResult) {
	r[prefix+"_in"] = p.in.Load()
	r[prefix+"_out"] = p.out.Load()
	r[prefix+"_loss_drops"] = p.lossDrops.Load()
	r[prefix+"_queue_drops"] = p.queueDrops.Load()
	if n := p.spills.Load(); n > 0 {
		r[prefix+"_spills"] = n
	}
}

// perfForwarder is itestForwarder with an impaired pipe in each direction:
// it relays UDP between clients and a server (the relay, or the WireGuard
// server for the bare reference), one upstream socket per client address.
type perfForwarder struct {
	front    *net.UDPConn
	relay    *net.UDPAddr
	up, down *perfPipe
	mu       sync.Mutex
	flows    map[netip.AddrPort]*net.UDPConn
	closed   bool
	workers  sync.WaitGroup
}

func perfForward(t *testing.T, front *net.UDPConn, relay netip.AddrPort, up, down perfImpair) *perfForwarder {
	t.Helper()
	f := &perfForwarder{front: front, relay: net.UDPAddrFromAddrPort(relay), flows: make(map[netip.AddrPort]*net.UDPConn)}
	f.up, f.down = newPerfPipe(up, &f.workers), newPerfPipe(down, &f.workers)
	_ = front.SetReadBuffer(4 << 20)
	_ = front.SetWriteBuffer(4 << 20)
	perfGo(&f.workers, "netem", f.run)
	t.Cleanup(f.close)
	return f
}

func (f *perfForwarder) run() {
	buf := make([]byte, 64<<10)
	var last netip.AddrPort
	var write func([]byte)
	for {
		n, client, err := f.front.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		if client != last || write == nil {
			upstream := f.flow(client)
			if upstream == nil {
				continue
			}
			last, write = client, func(packet []byte) { _, _ = upstream.Write(packet) }
		}
		f.up.send(buf[:n], write)
	}
}

func (f *perfForwarder) flow(client netip.AddrPort) *net.UDPConn {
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
	_ = upstream.SetReadBuffer(4 << 20)
	_ = upstream.SetWriteBuffer(4 << 20)
	f.flows[client] = upstream
	write := func(packet []byte) { _, _ = f.front.WriteToUDPAddrPort(packet, client) }
	perfGo(&f.workers, "netem", func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := upstream.Read(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue
			}
			f.down.send(buf[:n], write)
		}
	})
	return upstream
}

func (f *perfForwarder) close() {
	f.mu.Lock()
	f.closed = true
	f.front.Close()
	for _, upstream := range f.flows {
		upstream.Close()
	}
	f.mu.Unlock()
	f.up.close()
	f.down.close()
	f.workers.Wait()
}

// perfTCPProxy stands in front of the relay's TCP listener and applies the
// delay and the rate limit of a perfImpair to the byte stream in each
// direction. It terminates TCP, so it cannot lose packets, a limited rate
// makes the sender's socket block instead, and the kernel TCP of the carrier
// still sees a loopback RTT: its congestion control is not exercised.
type perfTCPProxy struct {
	listener net.Listener
	relay    string
	up, down perfImpair
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	workers  sync.WaitGroup

	upBytes, downBytes atomic.Uint64
}

func perfProxy(t *testing.T, listener net.Listener, relay string, up, down perfImpair) *perfTCPProxy {
	t.Helper()
	p := &perfTCPProxy{listener: listener, relay: relay, up: up, down: down, conns: make(map[net.Conn]struct{})}
	perfGo(&p.workers, "netem", p.accept)
	t.Cleanup(p.close)
	return p
}

func (p *perfTCPProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *perfTCPProxy) accept() {
	for {
		client, err := p.listener.Accept()
		if err != nil {
			return
		}
		if !p.track(client) {
			return
		}
		perfGo(&p.workers, "netem", func() { p.serve(client.(*net.TCPConn)) })
	}
}

func (p *perfTCPProxy) serve(client *net.TCPConn) {
	defer client.Close()
	upstream, err := net.Dial("tcp4", p.relay)
	if err != nil {
		return
	}
	defer upstream.Close()
	if !p.track(upstream) {
		return
	}
	relay := upstream.(*net.TCPConn)
	if p.up.rate > 0 || p.down.rate > 0 {
		// Without this the proxy's socket buffers, megabytes on loopback,
		// would be the queue of the emulated bottleneck.
		for _, c := range []*net.TCPConn{client, relay} {
			_ = c.SetReadBuffer(64 << 10)
			_ = c.SetWriteBuffer(64 << 10)
		}
	}
	var pumps sync.WaitGroup
	perfGo(&pumps, "netem", func() { p.pump(client, relay, p.up, &p.upBytes) })
	perfGo(&pumps, "netem", func() { p.pump(relay, client, p.down, &p.downBytes) })
	pumps.Wait()
}

type perfChunk struct {
	at   time.Time
	data []byte
}

// pump copies src to dst through the rate limit and the delay. When either
// side fails it closes both, which ends the other pump.
func (p *perfTCPProxy) pump(src, dst *net.TCPConn, cfg perfImpair, counter *atomic.Uint64) {
	defer src.Close()
	defer dst.Close()
	size := 32 << 10
	var bucket *perfBucket
	if cfg.rate > 0 {
		size = 4 << 10
		bucket = newPerfBucket(cfg.rate, cfg.burst)
	}
	chunks := make(chan perfChunk, 8192)
	var writer sync.WaitGroup
	perfGo(&writer, "netem", func() {
		failed := false
		for c := range chunks {
			if failed {
				continue
			}
			perfSleep(time.Until(c.at))
			if _, err := dst.Write(c.data); err != nil {
				failed = true
				src.Close()
				continue
			}
			counter.Add(uint64(len(c.data)))
		}
	})
	buf := make([]byte, size)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if bucket != nil {
				perfSleep(bucket.reserve(n))
			}
			chunks <- perfChunk{at: time.Now().Add(cfg.delay), data: slices.Clone(buf[:n])}
		}
		if err != nil {
			break
		}
	}
	close(chunks)
	writer.Wait()
}

func (p *perfTCPProxy) close() {
	p.mu.Lock()
	p.closed = true
	p.listener.Close()
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	p.workers.Wait()
}

// ---- environment ----------------------------------------------------------

// perfPath describes the tunnel under test and the path in front of it.
type perfPath struct {
	// carrier is the only carrier the tunnel may use. CarrierNone is the
	// reference without Cuven: a bare wireguard-go client that talks to the
	// WireGuard server over loopback UDP with wireguard-go's own bind.
	carrier Carrier
	level   cover.Level
	// impaired puts the UDP forwarder and the TCP proxy between the client
	// and the relay, with up for client to relay and down for the reverse.
	// Without it the client reaches the relay's sockets directly.
	impaired bool
	up, down perfImpair
	// tcpUp and tcpDown, when set, replace up and down on the TCP proxy, so
	// the HTTPS/3 and TCP carriers cross different paths.
	tcpUp, tcpDown *perfImpair
	// carriers, when set, is Config.Carriers instead of [carrier]; the
	// tunnel must still start on carrier.
	carriers []Carrier
	// udpPath, when set with impaired, relays the UDP between front and the
	// relay (or the WireGuard server) instead of perfForward: the controller
	// lab's advlab/emulate path (wg/cc_lab_test.go).
	udpPath func(t *testing.T, front *net.UDPConn, relay netip.AddrPort)
	// relayOptions, when set, adjusts the HTTPS relay's options (the
	// controller lab's relay-side controller).
	relayOptions func(*cuventransport.HTTPS3Options)
	// configure, when set, adjusts the client's and the relay's
	// configuration before they start (the controller lab's per-session
	// controllers: the client's TunnelCC and the relay's NEG offer).
	configure func(*Config, *cuventransport.RelayConfig)
	// label, when set, is the row's name instead of the carrier's (the cost cell's A/B arms).
	label string
}

// forward starts the impaired UDP path from front to relay.
func (p perfPath) forward(t *testing.T, env *perfEnv, front *net.UDPConn, relay netip.AddrPort) {
	if p.udpPath != nil {
		p.udpPath(t, front, relay)
		return
	}
	env.fwd = perfForward(t, front, relay, p.up, p.down)
}

func (p perfPath) carrierList() []Carrier {
	if p.carriers != nil {
		return p.carriers
	}
	return []Carrier{p.carrier}
}

// tcpImpairs returns the impairments of the TCP proxy.
func (p perfPath) tcpImpairs() (up, down perfImpair) {
	up, down = p.up, p.down
	if p.tcpUp != nil {
		up = *p.tcpUp
	}
	if p.tcpDown != nil {
		down = *p.tcpDown
	}
	return up, down
}

func (p perfPath) name() string {
	if p.label != "" {
		return p.label
	}
	if p.carrier == CarrierNone {
		return "wg"
	}
	return p.carrier.String()
}

func perfLevelName(level cover.Level) string {
	switch level {
	case cover.Balanced:
		return "balanced"
	case cover.Strong:
		return "strong"
	default:
		return "off"
	}
}

// describe fills in the fields that identify a path in a result.
func (p perfPath) describe(r perfResult) {
	r["carrier"] = p.name()
	r["level"] = perfLevelName(p.level)
	p.describeImpairment(r)
}

func (p perfPath) describeImpairment(r perfResult) {
	r["impaired"] = p.impaired
	if p.impaired {
		r["rtt_ms"] = perfRound(float64(p.up.delay+p.down.delay)/float64(time.Millisecond), 1)
		r["loss_pct"] = perfRound(p.up.loss*100, 2)
		r["rate_mbit"] = perfRound(float64(p.up.rate)/1e6, 2)
		r["queue_ms"] = perfRound(float64(p.up.queue)/float64(time.Millisecond), 1)
	}
}

// perfSymmetric is a path with the same impairment in both directions.
func perfSymmetric(carrier Carrier, level cover.Level, rtt time.Duration, loss float64, rate int, queue time.Duration) perfPath {
	one := perfImpair{delay: rtt / 2, loss: loss, rate: rate, queue: queue}
	return perfPath{carrier: carrier, level: level, impaired: true, up: one, down: one}
}

type perfEnv struct {
	path   perfPath
	server *testServer
	client *Tunnel
	fwd    *perfForwarder
	proxy  *perfTCPProxy
	tap    *perfTap
	// opened is how long Open took: the carrier's handshakes and the
	// WireGuard handshake.
	opened time.Duration
}

// perfStart starts a WireGuard server, the relay p.carrier needs, the
// emulated path and a client tunnel through them.
func perfStart(t *testing.T, p perfPath) *perfEnv {
	t.Helper()
	clientKey, serverKey := newWireGuardKey(t), newWireGuardKey(t)
	psk := randomSharedKey(t)
	env := &perfEnv{path: p}
	perfRole("wgserver", func() {
		env.server = startWireGuardServer(t, serverKey, clientKey.PublicKey(), psk)
	})
	listenUDP := func() *net.UDPConn {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return socket
	}
	if p.carrier == CarrierNone {
		endpoint := env.server.addr
		if p.impaired {
			front := listenUDP()
			p.forward(t, env, front, endpoint)
			endpoint = front.LocalAddr().(*net.UDPAddr).AddrPort()
		}
		started := time.Now()
		perfRole("client", func() { env.client = perfBareClient(t, clientKey, serverKey, psk, endpoint) })
		env.opened = time.Since(started)
		return env
	}

	relayKey := randomSharedKey(t)
	cfg := Config{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:  base64.StdEncoding.EncodeToString(psk),
		TransportKey:  base64.StdEncoding.EncodeToString(relayKey),
		ServerName:    testServerName,
		Carriers:      p.carrierList(),
		Obfuscation:   p.level,
	}
	if os.Getenv("CUVEN_PERF_BUFCAP") == "0" {
		cuventransport.BufferedCapsules = false
	}
	if v := os.Getenv("CUVEN_PERF_H2LITE"); v != "" {
		tcpCarrierH2lite.Store(v == "1")
	}
	if n, err := strconv.Atoi(os.Getenv("CUVEN_PERF_BATCH")); err == nil {
		SetPacketBatchSize(n)
	}
	relayCfg := cuventransport.RelayConfig{Key: relayKey, Upstream: env.server.addr, MaxPeersPerIP: 64}
	// As cuven-wg-relay's default -envelope-v4=h3,tcp (Solomon push); CUVEN_PERF_EV4=0 measures version 3.
	// The raw UDP relay has no negotiation (it refuses an offer), so only the HTTPS carriers get ev4.
	if os.Getenv("CUVEN_PERF_EV4") != "0" {
		if p.carrier != CarrierUDP {
			relayCfg.Negotiation.EnvelopeV4 = cuventransport.EnvelopeV4Kinds{H3: true, TCP: true}
			relayCfg.Negotiation.Offer = relayCfg.Negotiation.Offer.With(cuventransport.NegEV4).With(cuventransport.NegE4C)
		}
	} else {
		was := envelopeV4Default.Load()
		SetEnvelopeV4Default(false)
		t.Cleanup(func() { SetEnvelopeV4Default(was) })
	}
	if p.configure != nil {
		p.configure(&cfg, &relayCfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var endpoint netip.AddrPort
	if p.carrier == CarrierUDP {
		relayUDP := listenUDP()
		endpoint = relayUDP.LocalAddr().(*net.UDPAddr).AddrPort()
		if p.impaired {
			front := listenUDP()
			p.forward(t, env, front, endpoint)
			endpoint = front.LocalAddr().(*net.UDPAddr).AddrPort()
		}
		perfRole("relay", func() {
			go func() { done <- cuventransport.ServeRelay(ctx, relayUDP, relayCfg) }()
		})
	} else {
		serverTLS, roots, _ := newTLSConfig(t, testServerName)
		cfg.HTTPS3, cfg.RootCAs = true, roots
		var relayUDP *net.UDPConn
		var relayTCP net.Listener
		if p.impaired {
			relayUDP = listenUDP()
			var err error
			if relayTCP, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
			frontUDP, frontTCP := itestListenPair(t)
			p.forward(t, env, frontUDP, relayUDP.LocalAddr().(*net.UDPAddr).AddrPort())
			tcpUp, tcpDown := p.tcpImpairs()
			env.proxy = perfProxy(t, frontTCP, relayTCP.Addr().String(), tcpUp, tcpDown)
			endpoint = frontTCP.Addr().(*net.TCPAddr).AddrPort()
		} else {
			relayUDP, relayTCP = itestListenPair(t)
			endpoint = relayTCP.Addr().(*net.TCPAddr).AddrPort()
		}
		opts := cuventransport.HTTPS3Options{MaxCoverLevel: 2, H2liteRelay: os.Getenv("CUVEN_H2LITE_RELAY") == "1"}
		if p.relayOptions != nil {
			p.relayOptions(&opts)
		}
		perfRole("relay", func() {
			go func() {
				done <- cuventransport.ServeHTTPSRelay(ctx, relayUDP, relayTCP, serverTLS, serverTLS, relayCfg, opts)
			}()
		})
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("relay stopped with error: %v", err)
		}
	})
	cfg.Endpoint = endpoint.String()
	started := time.Now()
	perfRole("client", func() { env.client = itestOpen(t, t.Context(), cfg, itestHealth()) })
	env.opened = time.Since(started)
	if got := env.client.Carrier(); got != p.carrier.String() {
		t.Fatalf("carrier %q, want %q", got, p.carrier)
	}
	if p.level != cover.Off && p.carrier != CarrierUDP {
		if granted := env.client.RelayCoverLevel(); granted != p.level {
			t.Fatalf("relay granted cover level %d, want %d", granted, p.level)
		}
	}
	env.installTap()
	return env
}

// perfBareClient is a wireguard-go device on a memory TUN that reaches the
// WireGuard server over UDP with wireguard-go's default bind, wrapped in a
// Tunnel so the workloads can use its TUN. Only tun and device are set.
func perfBareClient(t *testing.T, clientKey, serverKey *ecdh.PrivateKey, psk []byte, server netip.AddrPort) *Tunnel {
	t.Helper()
	tun := newMemoryTUN(1280)
	dev := device.NewDevice(tun, perfWireGuardBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		hex.EncodeToString(clientKey.Bytes()), hex.EncodeToString(serverKey.PublicKey().Bytes()), hex.EncodeToString(psk), server))
	if err == nil {
		err = dev.Up()
	}
	if err != nil {
		t.Fatalf("bare WireGuard client: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := waitForHandshake(ctx, dev); err != nil {
		t.Fatal(err)
	}
	return &Tunnel{device: dev, tun: tun}
}

// perfTap counts what the HTTPS/3 carrier's writer hands to quic-go and how
// long quic-go keeps it waiting.
type perfTap struct {
	inner cuventransport.DatagramWriter

	datagrams, failed, tooLarge, capsules, slow atomic.Uint64
	busy                                        atomic.Int64 // Nanoseconds inside SendDatagram.
}

func (p *perfTap) SendDatagram(data []byte) error {
	started := time.Now()
	err := p.inner.SendDatagram(data)
	elapsed := time.Since(started)
	p.busy.Add(int64(elapsed))
	if elapsed > time.Millisecond {
		p.slow.Add(1)
	}
	switch {
	case err == nil:
		p.datagrams.Add(1)
	default:
		if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			p.tooLarge.Add(1)
		} else {
			p.failed.Add(1)
		}
	}
	return err
}

func (p *perfTap) TryWriteAll(data []byte) error {
	p.capsules.Add(1)
	return p.inner.TryWriteAll(data)
}

func (e *perfEnv) carrierConn() carrierConn {
	if e.client.mgr == nil {
		return nil
	}
	if ac := e.client.mgr.current.Load(); ac != nil {
		return ac.conn
	}
	return nil
}

// installTap puts a perfTap between the HTTPS/3 carrier's writer and its
// stream. The writer goroutine only uses the stream under writeMu.
func (e *perfEnv) installTap() {
	carrier, ok := e.carrierConn().(*https3Carrier)
	if !ok {
		return
	}
	carrier.writeMu.Lock()
	defer carrier.writeMu.Unlock()
	e.tap = &perfTap{inner: carrier.writer.stream}
	carrier.writer.stream = e.tap
}

// perfDeviceBytes returns a device's tx_bytes and rx_bytes. The UAPI dump
// also holds the private key; nothing else of it is kept.
func perfDeviceBytes(dev *device.Device) (tx, rx uint64) {
	state, err := dev.IpcGet()
	if err != nil {
		return 0, 0
	}
	for line := range strings.Lines(state) {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "tx_bytes="); ok {
			tx, _ = strconv.ParseUint(value, 10, 64)
		} else if value, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			rx, _ = strconv.ParseUint(value, 10, 64)
		}
	}
	return tx, rx
}

// perfUDPCounters reads the kernel's UDP counters of this network namespace:
// datagrams dropped because a socket's receive or send buffer was full. Other
// processes in the namespace count there too.
func perfUDPCounters() (rcvbufErrors, sndbufErrors uint64) {
	data, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return 0, 0
	}
	var names []string
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "Udp:" {
			continue
		}
		if names == nil {
			names = fields
			continue
		}
		for i, name := range names {
			if i >= len(fields) {
				break
			}
			value, _ := strconv.ParseUint(fields[i], 10, 64)
			switch name {
			case "RcvbufErrors":
				rcvbufErrors = value
			case "SndbufErrors":
				sndbufErrors = value
			}
		}
	}
	return rcvbufErrors, sndbufErrors
}

func perfCPU() time.Duration {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return 0
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// perfSnapshot is the state of every counter the harness can read.
type perfSnapshot struct {
	at                                     time.Time
	cpu                                    time.Duration
	clientTx, clientRx, serverTx, serverRx uint64
	envelopes                              uint64
	wireSent, wireReceived                 uint64
	quic                                   quic.ConnectionStats
	hasQUIC                                bool
	datagrams, tooLarge, capsules, slow    uint64
	busy                                   int64
	rcvbufErrors, sndbufErrors             uint64
	mem                                    runtime.MemStats
}

func (e *perfEnv) snapshot() perfSnapshot {
	s := perfSnapshot{at: time.Now(), cpu: perfCPU()}
	s.clientTx, s.clientRx = perfDeviceBytes(e.client.device)
	s.serverTx, s.serverRx = perfDeviceBytes(e.server.dev)
	if e.client.mgr != nil {
		s.envelopes = e.client.mgr.envelopes.Load()
		s.wireSent, s.wireReceived, _, _, _ = e.client.WireStats()
	}
	if carrier, ok := e.carrierConn().(*https3Carrier); ok {
		s.quic, s.hasQUIC = carrier.conn.ConnectionStats(), true
	}
	if e.tap != nil {
		s.datagrams, s.tooLarge, s.capsules = e.tap.datagrams.Load(), e.tap.tooLarge.Load(), e.tap.capsules.Load()
		s.slow, s.busy = e.tap.slow.Load(), e.tap.busy.Load()
	}
	s.rcvbufErrors, s.sndbufErrors = perfUDPCounters()
	runtime.ReadMemStats(&s.mem)
	return s
}

// since adds the differences between two snapshots to r. packets is the
// number of inner packets delivered in between, for the per-packet figures.
func (s perfSnapshot) since(before perfSnapshot, packets uint64, r perfResult) {
	elapsed := s.at.Sub(before.at).Seconds()
	cpu := (s.cpu - before.cpu).Seconds()
	r["cpu_cores"] = perfRound(cpu/elapsed, 2)
	r["wg_client_tx_bytes"] = s.clientTx - before.clientTx
	r["wg_client_rx_bytes"] = s.clientRx - before.clientRx
	r["wg_server_tx_bytes"] = s.serverTx - before.serverTx
	r["wg_server_rx_bytes"] = s.serverRx - before.serverRx
	r["client_envelopes_in"] = s.envelopes - before.envelopes
	r["wire_sent_bytes"] = perfDelta(s.wireSent, before.wireSent)
	r["wire_received_bytes"] = perfDelta(s.wireReceived, before.wireReceived)
	r["udp_rcvbuf_errors"] = perfDelta(s.rcvbufErrors, before.rcvbufErrors)
	r["udp_sndbuf_errors"] = perfDelta(s.sndbufErrors, before.sndbufErrors)
	if s.hasQUIC && before.hasQUIC {
		r["quic_packets_sent"] = perfDelta(s.quic.PacketsSent, before.quic.PacketsSent)
		r["quic_packets_lost"] = perfDelta(s.quic.PacketsLost, before.quic.PacketsLost)
		r["quic_packets_received"] = perfDelta(s.quic.PacketsReceived, before.quic.PacketsReceived)
		r["quic_packets_missing"] = perfDelta(s.quic.PacketsMissing, before.quic.PacketsMissing)
		r["quic_cwnd_bytes"] = s.quic.CongestionWindow
		r["quic_srtt_ms"] = perfMs(s.quic.SmoothedRTT)
		r["quic_min_rtt_ms"] = perfMs(s.quic.MinRTT)
		r["h3_datagrams"] = s.datagrams - before.datagrams
		r["h3_too_large"] = s.tooLarge - before.tooLarge
		r["h3_capsules"] = s.capsules - before.capsules
		r["h3_slow_sends"] = s.slow - before.slow
		// The share of the window the carrier's writer spent blocked in
		// quic-go's SendDatagram (its 32-datagram queue full).
		r["h3_send_blocked"] = perfRound(float64(s.busy-before.busy)/1e9/elapsed, 3)
	}
	mallocs := s.mem.Mallocs - before.mem.Mallocs
	bytes := s.mem.TotalAlloc - before.mem.TotalAlloc
	r["gc_cycles"] = s.mem.NumGC - before.mem.NumGC
	r["gc_pause_ms"] = perfRound(float64(s.mem.PauseTotalNs-before.mem.PauseTotalNs)/1e6, 2)
	r["heap_inuse_mb"] = perfRound(float64(s.mem.HeapInuse)/(1<<20), 1)
	r["alloc_mb_per_s"] = perfRound(float64(bytes)/(1<<20)/elapsed, 1)
	if packets > 0 {
		r["cpu_us_per_packet"] = perfRound(cpu*1e6/float64(packets), 2)
		r["mallocs_per_packet"] = perfRound(float64(mallocs)/float64(packets), 2)
		r["alloc_bytes_per_packet"] = perfRound(float64(bytes)/float64(packets), 0)
	}
}

// perfGauges samples queue lengths once a millisecond (in practice about
// every 1.1 ms: Go's timers).
type perfGauges struct {
	names []string
	read  []func() int
	sum   []int64
	max   []int
	n     int64
	stop  chan struct{}
	done  sync.WaitGroup
}

func (e *perfEnv) gauges() *perfGauges {
	g := &perfGauges{stop: make(chan struct{})}
	add := func(name string, read func() int) {
		g.names = append(g.names, name)
		g.read = append(g.read, read)
	}
	clientTUN, serverTUN := e.client.tun, e.server.tun
	add("client_tun_in", func() int { return len(clientTUN.ingress) })
	add("client_tun_out", func() int { return len(clientTUN.egress) })
	add("server_tun_in", func() int { return len(serverTUN.ingress) })
	add("server_tun_out", func() int { return len(serverTUN.egress) })
	if mgr := e.client.mgr; mgr != nil {
		add("client_sink", func() int { return len(mgr.sink) })
	}
	queueLen := func(q *sendq.Queue) func() int { return q.DataQueued }
	switch carrier := e.carrierConn().(type) {
	case *https3Carrier:
		add("carrier_send_queue", queueLen(carrier.queue))
		add("carrier_incoming", func() int { return len(carrier.incoming) })
	case *tcpCarrier:
		add("carrier_send_queue", queueLen(carrier.queue))
		add("carrier_incoming", func() int { return len(carrier.incoming) })
		if _, ok := perfNotSent(carrier.tcp); ok {
			add("carrier_tcp_notsent_bytes", func() int { n, _ := perfNotSent(carrier.tcp); return n })
		}
	}
	if obf := e.client.obf; obf != nil && obf.delay != nil {
		add("client_delay_line", obf.delay.Len)
	}
	if e.fwd != nil && e.fwd.up.shaped != nil {
		add("path_up_queue_bytes", func() int { return int(e.fwd.up.queued.Load()) })
		add("path_down_queue_bytes", func() int { return int(e.fwd.down.queued.Load()) })
	}
	g.sum, g.max = make([]int64, len(g.read)), make([]int, len(g.read))
	perfGo(&g.done, "harness", func() {
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-g.stop:
				return
			case <-tick.C:
			}
			for i, read := range g.read {
				v := read()
				g.sum[i] += int64(v)
				g.max[i] = max(g.max[i], v)
			}
			g.n++
		}
	})
	return g
}

// finish stops the sampling and adds "q_<name>": [mean, max] to r.
func (g *perfGauges) finish(r perfResult) {
	close(g.stop)
	g.done.Wait()
	if g.n == 0 {
		return
	}
	for i, name := range g.names {
		r["q_"+name] = []float64{perfRound(float64(g.sum[i])/float64(g.n), 1), float64(g.max[i])}
	}
}

// finish adds the path's and the tunnel's counters to r.
func (e *perfEnv) finish(r perfResult) {
	r["open_ms"] = perfMs(e.opened)
	if e.fwd != nil {
		e.fwd.up.stats("path_up", r)
		e.fwd.down.stats("path_down", r)
	}
	if e.proxy != nil {
		r["proxy_up_bytes"] = e.proxy.upBytes.Load()
		r["proxy_down_bytes"] = e.proxy.downBytes.Load()
	}
	if e.client.mgr != nil {
		counters := e.client.Counters()
		r["carrier_reconnects"] = counters.CarrierReconnects
		r["path_migrations"] = counters.PathMigrations
		r["cover_sent_bytes"] = counters.CoverBytesSent
		r["cover_received_bytes"] = counters.CoverBytesReceived
		r["padding_sent_bytes"] = counters.PaddingBytesSent
		r["padding_received_bytes"] = counters.PaddingBytesReceived
		r["carrier_end"] = e.client.Carrier()
		select {
		case <-e.client.Done():
			r["tunnel_closed"] = fmt.Sprint(e.client.failed())
		default:
		}
	}
}

// alive reports whether the tunnel still runs on the carrier under test.
func (e *perfEnv) alive() bool {
	select {
	case <-e.client.tun.done:
		return false
	default:
	}
	return e.client.mgr == nil || e.client.Carrier() == e.path.carrier.String()
}

// ---- packets --------------------------------------------------------------

// perfPacket writes an IPv4/UDP packet of len(buf) bytes with the harness
// header: "CVPF", the kind, whether it counts, the sequence number and the
// time it was sent. Neither wireguard-go nor the memory TUN checks the IPv4
// checksum, so it is left zero.
func perfPacket(buf []byte, up bool, kind byte, measured bool, sequence uint64, sent time.Time) {
	source, destination := perfServerAddr, perfClientAddr
	if up {
		source, destination = perfClientAddr, perfServerAddr
	}
	size := len(buf)
	clear(buf[:perfHeader])
	buf[0] = 0x45
	binary.BigEndian.PutUint16(buf[2:4], uint16(size))
	buf[8], buf[9] = 64, 17
	copy(buf[12:16], source[:])
	copy(buf[16:20], destination[:])
	binary.BigEndian.PutUint16(buf[20:22], 40000)
	binary.BigEndian.PutUint16(buf[22:24], 40001)
	binary.BigEndian.PutUint16(buf[24:26], uint16(size-20))
	copy(buf[28:32], "CVPF")
	buf[32] = kind
	if measured {
		buf[33] = 1
	}
	binary.BigEndian.PutUint64(buf[36:44], sequence)
	binary.BigEndian.PutUint64(buf[44:52], uint64(sent.Sub(perfEpoch)))
}

// perfParse reads the harness header of a packet.
func perfParse(packet []byte) (kind byte, measured bool, sequence uint64, sent time.Duration, ok bool) {
	if len(packet) < perfHeader || packet[9] != 17 || string(packet[28:32]) != "CVPF" {
		return 0, false, 0, 0, false
	}
	return packet[32], packet[33] == 1, binary.BigEndian.Uint64(packet[36:44]), time.Duration(binary.BigEndian.Uint64(packet[44:52])), true
}

// perfPush queues a copy of packet on a memory TUN's ingress and waits while
// the queue is full: a packet pump that is never faster than the tunnel. (The
// app's pump, WritePacket, drops instead.) It reports false once stop or the
// TUN is closed.
func perfPush(tun *memoryTUN, packet []byte, stop <-chan struct{}) bool {
	select {
	case tun.ingress <- slices.Clone(packet):
		return true
	case <-tun.done:
		return false
	case <-stop:
		return false
	}
}

// perfMix is the mixed-size run: the simple IMIX proportions 7:4:1 with the
// tunnel MTU as the largest size (mean 336 bytes).
var perfMix = [12]int{64, 576, 64, 64, 1280, 576, 64, 64, 576, 64, 576, 64}

// perfDelays are one-way delays.
type perfDelays struct {
	sent, received int
	samples        []time.Duration
}

func (d *perfDelays) report(prefix string, r perfResult) {
	if d.sent > 0 {
		r[prefix+"sent"] = d.sent
		r[prefix+"received"] = d.received
		r[prefix+"loss_pct"] = perfRound(100*float64(max(d.sent-d.received, 0))/float64(d.sent), 2)
	}
	if len(d.samples) == 0 {
		return
	}
	sorted := slices.Clone(d.samples)
	slices.Sort(sorted)
	at := func(q float64) float64 {
		return perfMs(sorted[min(int(q*float64(len(sorted))), len(sorted)-1)])
	}
	r[prefix+"samples"] = len(sorted)
	r[prefix+"min_ms"] = perfMs(sorted[0])
	r[prefix+"p50_ms"] = at(0.50)
	r[prefix+"p90_ms"] = at(0.90)
	r[prefix+"p99_ms"] = at(0.99)
	r[prefix+"max_ms"] = perfMs(sorted[len(sorted)-1])
}

// ---- workloads W1 and W3 --------------------------------------------------

// perfRaw describes a raw packet workload in one direction: a flood of
// numbered packets as fast as the sending TUN accepts them (W1), latency
// probes at 100 per second (W3), or both.
type perfRaw struct {
	up    bool
	flood bool
	size  int // 0 selects perfMix.
	// rate paces the flood at this many bits per second of inner packets,
	// in bursts once a timer tick (about 1.1 ms); 0 sends as fast as the TUN
	// accepts.
	rate    int
	probes  bool
	warm    time.Duration
	measure time.Duration
}

func (w perfRaw) name() string {
	switch {
	case w.rate > 0:
		return fmt.Sprintf("w1-paced%d", w.rate/1_000_000)
	case w.flood && w.probes:
		return "w3-loaded"
	case w.probes:
		return "w3-idle"
	case w.size == 0:
		return "w1-mixed"
	default:
		return "w1-" + strconv.Itoa(w.size)
	}
}

// perfRunRaw runs w on env and returns the measurement. The flood and the
// probes have their own goroutines and block on the same full TUN queue, so
// under load a probe waits behind the flood, as a packet of another flow
// waits behind a bulk transfer in the app's packet pump.
func perfRunRaw(t *testing.T, env *perfEnv, w perfRaw) perfResult {
	t.Helper()
	sendTUN, receive := env.server.tun, env.client.tun.egress
	if w.up {
		sendTUN, receive = env.client.tun, env.server.tun.egress
	}
	var (
		receivers, senders      sync.WaitGroup
		stop                    = make(chan struct{})
		quit                    = make(chan struct{})
		measuring               atomic.Bool
		accepted, acceptedBytes atomic.Uint64
		probesSent              atomic.Int64
		// Only the receiver touches these until it ends.
		delivered, deliveredBytes, reordered, foreign, lastFlood uint64
		probes, flood                                            perfDelays
	)
	perfGo(&receivers, "harness", func() {
		for {
			var packet []byte
			select {
			case <-quit:
				return
			case packet = <-receive:
			}
			now := time.Since(perfEpoch)
			kind, measured, sequence, sent, ok := perfParse(packet)
			if !ok {
				foreign++
				continue
			}
			switch kind {
			case perfKindFlood:
				if sequence < lastFlood {
					reordered++
				}
				lastFlood = max(lastFlood, sequence)
				if measured {
					delivered++
					deliveredBytes += uint64(len(packet))
					if delivered%perfFloodSample == 0 {
						flood.samples = append(flood.samples, now-sent)
					}
				}
			case perfKindProbe:
				if measured {
					probes.received++
					probes.samples = append(probes.samples, now-sent)
				}
			}
		}
	})
	if w.flood {
		perfGo(&senders, "harness", func() {
			buf := make([]byte, 1280)
			started := time.Now()
			var paced uint64 // bits sent so far, when paced
			for sequence := uint64(1); ; sequence++ {
				size := w.size
				if size == 0 {
					size = perfMix[sequence%uint64(len(perfMix))]
				}
				if w.rate > 0 {
					for float64(paced) >= time.Since(started).Seconds()*float64(w.rate) {
						select {
						case <-stop:
							return
						default:
						}
						time.Sleep(500 * time.Microsecond)
					}
					paced += uint64(size) * 8
				}
				counts := measuring.Load()
				perfPacket(buf[:size], w.up, perfKindFlood, counts, sequence, time.Now())
				if !perfPush(sendTUN, buf[:size], stop) {
					return
				}
				if counts {
					accepted.Add(1)
					acceptedBytes.Add(uint64(size))
				}
			}
		})
	}
	if w.probes {
		perfGo(&senders, "harness", func() {
			probe := make([]byte, perfProbeSize)
			tick := time.NewTicker(perfProbeGap)
			defer tick.Stop()
			for sequence := uint64(1); ; sequence++ {
				select {
				case <-stop:
					return
				case <-tick.C:
				}
				counts := measuring.Load()
				perfPacket(probe, w.up, perfKindProbe, counts, sequence, time.Now())
				if !perfPush(sendTUN, probe, stop) {
					return
				}
				if counts {
					probesSent.Add(1)
				}
			}
		})
	}

	time.Sleep(w.warm)
	before := env.snapshot()
	gauges := env.gauges()
	measuring.Store(true)
	from := time.Now()
	time.Sleep(w.measure)
	measuring.Store(false)
	window := time.Since(from)
	after := env.snapshot()
	r := perfResult{}
	gauges.finish(r)
	close(stop)
	senders.Wait()
	// Let what is in flight arrive: the path's delay and its queues.
	time.Sleep(500*time.Millisecond + 2*(env.path.up.delay+env.path.down.delay) + env.path.up.queue)
	close(quit)
	receivers.Wait()

	env.path.describe(r)
	r["workload"] = w.name()
	r["dir"] = map[bool]string{true: "up", false: "down"}[w.up]
	r["seconds"] = perfRound(window.Seconds(), 2)
	if w.flood {
		size := "mixed"
		if w.size != 0 {
			size = strconv.Itoa(w.size)
		}
		r["size"] = size
		if w.rate > 0 {
			r["offered_mbit"] = w.rate / 1_000_000
		}
		got := accepted.Load()
		r["accepted"] = got
		r["delivered"] = delivered
		r["accepted_pps"] = perfRound(float64(got)/window.Seconds(), 0)
		r["delivered_pps"] = perfRound(float64(delivered)/window.Seconds(), 0)
		r["accepted_mbit"] = perfRound(float64(acceptedBytes.Load())*8/window.Seconds()/1e6, 2)
		r["mbit"] = perfRound(float64(deliveredBytes)*8/window.Seconds()/1e6, 2)
		if got > 0 {
			r["flood_loss_pct"] = perfRound(100*(1-float64(delivered)/float64(got)), 2)
		}
		r["reordered"] = reordered
		flood.report("flood_", r)
		after.since(before, delivered, r)
	} else {
		after.since(before, 0, r)
	}
	if w.probes {
		probes.sent = int(probesSent.Load())
		probes.report("probe_", r)
	}
	if foreign > 0 {
		r["foreign_packets"] = foreign
	}
	env.finish(r)
	return r
}

// ---- workload W2 ----------------------------------------------------------

// perfTuneStack gives a gVisor stack buffers large enough that the window is
// not what limits a transfer over a long path: 8 MiB at a round trip of 200 ms
// allows 335 Mbit/s, where gVisor's default of 1 MiB allows 42. gVisor uses
// CUBIC with HyStart by default (CUVEN_PERF_INNER_CC=reno selects NewReno,
// which has no delay-based slow-start exit); itestNewPeer already selected
// classic SACK recovery.
func perfTuneStack(t *testing.T, s *stack.Stack) {
	t.Helper()
	send := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 8 << 20, Max: 8 << 20}
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 8 << 20, Max: 8 << 20}
	options := []tcpip.SettableTransportProtocolOption{&send, &receive}
	if cc := os.Getenv("CUVEN_PERF_INNER_CC"); cc != "" {
		option := tcpip.CongestionControlOption(cc)
		options = append(options, &option)
	}
	for _, option := range options {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, option); err != nil {
			t.Fatalf("gVisor TCP option: %v", err)
		}
	}
}

// perfTCPState returns the congestion state of the established gVisor TCP
// endpoint on s with the largest congestion window.
func perfTCPState(s *stack.Stack) (info tcpip.TCPInfoOption, ok bool) {
	for _, registered := range s.RegisteredEndpoints() {
		endpoint, isEndpoint := registered.(tcpip.Endpoint)
		if !isEndpoint {
			continue
		}
		var current tcpip.TCPInfoOption
		if endpoint.GetSockOpt(&current) != nil || current.State != tcpip.EndpointState(tcp.StateEstablished) {
			continue
		}
		if !ok || current.SndCwnd > info.SndCwnd {
			info, ok = current, true
		}
	}
	return info, ok
}

// perfLink is a pair of gVisor stacks with a path between them: the tunnel,
// or perfDirect's impaired pipes.
type perfLink struct {
	env         *perfEnv // nil for perfDirect
	app, server *itestPeer
	// probeUp and probeDown send a raw packet into the path at the client
	// and at the server end.
	probeUp, probeDown func([]byte, <-chan struct{}) bool
	pipes              []*perfPipe
	path               perfPath
	// toApp and toServer watch the inner TCP segments that reach each end.
	toApp, toServer perfOrder
}

// perfOrder counts the inner TCP data segments that arrive at one end of a
// link: all of them, those that start before data already seen (a
// retransmission or a reordered segment) and those that leave a hole (a loss
// or a reordering before the tunnel's end). Only the end's receive pump calls
// observe.
type perfOrder struct {
	segments, late, holes atomic.Uint64
	flow                  uint32 // ports of the connection being followed
	next                  uint32 // sequence number after the highest byte seen
}

func (o *perfOrder) observe(packet []byte) {
	if len(packet) < 40 || packet[0]>>4 != 4 || packet[9] != 6 {
		return
	}
	ihl := int(packet[0]&0x0f) * 4
	if len(packet) < ihl+20 {
		return
	}
	segment := packet[ihl:]
	payload := int(binary.BigEndian.Uint16(packet[2:4])) - ihl - int(segment[12]>>4)*4
	if payload <= 0 {
		return
	}
	o.segments.Add(1)
	flow := binary.BigEndian.Uint32(segment[0:4])
	sequence := binary.BigEndian.Uint32(segment[4:8])
	end := sequence + uint32(payload)
	if flow != o.flow {
		o.flow, o.next = flow, end
		return
	}
	switch {
	case int32(sequence-o.next) < 0:
		o.late.Add(1)
	case sequence != o.next:
		o.holes.Add(1)
	}
	if int32(end-o.next) > 0 {
		o.next = end
	}
}

// perfConnect attaches a gVisor stack to each end of env's tunnel, as
// itestConnect does, and watches the inner TCP segments each end receives.
func perfConnect(t *testing.T, env *perfEnv) *perfLink {
	t.Helper()
	link := &perfLink{
		env:       env,
		path:      env.path,
		probeUp:   func(p []byte, stop <-chan struct{}) bool { return perfPush(env.client.tun, p, stop) },
		probeDown: func(p []byte, stop <-chan struct{}) bool { return perfPush(env.server.tun, p, stop) },
	}
	perfRole("gvisor", func() {
		link.app = itestNewPeer(t, netip.MustParseAddr(itestClient), env.client.WritePacket, func(ctx context.Context) ([]byte, error) {
			packet, err := env.client.ReadPacket(ctx)
			if err == nil {
				link.toApp.observe(packet)
			}
			return packet, err
		})
		link.server = itestNewPeer(t, netip.MustParseAddr(itestServer), env.server.tun.inject, func(ctx context.Context) ([]byte, error) {
			select {
			case packet := <-env.server.tun.egress:
				link.toServer.observe(packet)
				return packet, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	})
	return link
}

// perfDirect connects two gVisor stacks through impaired pipes without any
// tunnel: the inner TCP alone on the same path.
func perfDirect(t *testing.T, path perfPath) *perfLink {
	t.Helper()
	var workers sync.WaitGroup
	upPipe, downPipe := newPerfPipe(path.up, &workers), newPerfPipe(path.down, &workers)
	toServer, toClient := make(chan []byte, 4096), make(chan []byte, 4096)
	t.Cleanup(func() {
		upPipe.close()
		downPipe.close()
		workers.Wait()
	})
	// A full queue at the receiving end drops, as a full NIC ring would.
	deliver := func(queue chan []byte) func([]byte) {
		return func(packet []byte) {
			select {
			case queue <- slices.Clone(packet):
			default:
			}
		}
	}
	take := func(queue chan []byte) func(context.Context) ([]byte, error) {
		return func(ctx context.Context) ([]byte, error) {
			select {
			case packet := <-queue:
				return packet, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	toS, toC := deliver(toServer), deliver(toClient)
	link := &perfLink{
		path:      path,
		pipes:     []*perfPipe{upPipe, downPipe},
		probeUp:   func(p []byte, _ <-chan struct{}) bool { upPipe.send(p, toS); return true },
		probeDown: func(p []byte, _ <-chan struct{}) bool { downPipe.send(p, toC); return true },
	}
	perfRole("gvisor", func() {
		watched := func(queue chan []byte, order *perfOrder) func(context.Context) ([]byte, error) {
			next := take(queue)
			return func(ctx context.Context) ([]byte, error) {
				packet, err := next(ctx)
				if err == nil {
					order.observe(packet)
				}
				return packet, err
			}
		}
		link.app = itestNewPeer(t, netip.MustParseAddr(itestClient),
			func(packet []byte) error { upPipe.send(packet, toS); return nil }, watched(toClient, &link.toApp))
		link.server = itestNewPeer(t, netip.MustParseAddr(itestServer),
			func(packet []byte) error { downPipe.send(packet, toC); return nil }, watched(toServer, &link.toServer))
	})
	return link
}

// perfRunLinkProbes is idle W3 on a link whose ends already have gVisor
// stacks reading the TUNs (perfRunRaw's receiver would compete with them):
// probes from the server end to the app, read from the app's raw queue.
func perfRunLinkProbes(t *testing.T, link *perfLink, warm, measure time.Duration) perfResult {
	t.Helper()
	var (
		delays             perfDelays
		probing, receiving sync.WaitGroup
		measuring          atomic.Bool
		sent               atomic.Int64
		stop, quit         = make(chan struct{}), make(chan struct{})
	)
	perfGo(&receiving, "harness", func() {
		for {
			select {
			case <-quit:
				return
			case packet := <-link.app.raw:
				now := time.Since(perfEpoch)
				if kind, measured, _, at, ok := perfParse(packet); ok && kind == perfKindProbe && measured {
					delays.received++
					delays.samples = append(delays.samples, now-at)
				}
			}
		}
	})
	perfGo(&probing, "harness", func() {
		probe := make([]byte, perfProbeSize)
		tick := time.NewTicker(perfProbeGap)
		defer tick.Stop()
		for sequence := uint64(1); ; sequence++ {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			counts := measuring.Load()
			perfPacket(probe, false, perfKindProbe, counts, sequence, time.Now())
			if !link.probeDown(probe, stop) {
				return
			}
			if counts {
				sent.Add(1)
			}
		}
	})
	time.Sleep(warm)
	measuring.Store(true)
	time.Sleep(measure)
	measuring.Store(false)
	close(stop)
	probing.Wait()
	time.Sleep(300*time.Millisecond + 2*(link.path.up.delay+link.path.down.delay))
	close(quit)
	receiving.Wait()
	r := perfResult{"workload": "w3-idle", "dir": "down", "seconds": perfRound(measure.Seconds(), 2)}
	link.path.describe(r)
	delays.sent = int(sent.Load())
	delays.report("probe_", r)
	if link.env != nil {
		link.env.finish(r)
	}
	return r
}

// perfBulk is workload W2: one inner TCP connection that sends one way for
// warm+measure, or until limit bytes arrived, with latency probes in the same
// direction when probes is set.
type perfBulk struct {
	up      bool
	warm    time.Duration
	measure time.Duration
	limit   int64
	probes  bool
}

// perfRunBulk runs w over link and returns the goodput at the receiver
// during the measurement window.
func perfRunBulk(t *testing.T, link *perfLink, w perfBulk) perfResult {
	t.Helper()
	perfTuneStack(t, link.app.stack)
	perfTuneStack(t, link.server.stack)
	var received atomic.Int64
	var serving sync.WaitGroup
	closing := make(chan struct{})
	address := tcpip.AddrFromSlice(netip.MustParseAddr(itestServer).AsSlice())
	pattern := make([]byte, 64<<10)
	for i := range pattern {
		pattern[i] = byte(i % 251)
	}
	sink := func(conn net.Conn) {
		buf := make([]byte, 64<<10)
		for {
			n, err := conn.Read(buf)
			received.Add(int64(n))
			if err != nil {
				return
			}
		}
	}
	source := func(conn net.Conn) {
		for {
			select {
			case <-closing:
				return
			default:
			}
			if _, err := conn.Write(pattern); err != nil {
				return
			}
		}
	}
	deadline := time.Now().Add(w.warm + w.measure + 30*time.Second)
	var listeners []*gonet.TCPListener
	listen := func(port uint16, serve func(net.Conn)) {
		listener, err := gonet.ListenTCP(link.server.stack, tcpip.FullAddress{NIC: link.server.nic, Addr: address, Port: port}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("listen behind the WireGuard server: %v", err)
		}
		listeners = append(listeners, listener)
		perfGo(&serving, "gvisor", func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.SetDeadline(deadline)
				perfGo(&serving, "gvisor", func() {
					defer conn.Close()
					serve(conn)
				})
			}
		})
	}
	// The listeners close when the run ends, so the next run on the same
	// stacks can listen again.
	stopServing := sync.OnceFunc(func() {
		for _, listener := range listeners {
			listener.Close()
		}
		serving.Wait()
	})
	t.Cleanup(stopServing)
	sinkPort := uint16(1000 + perfPorts.Add(2)%60000)
	sourcePort := sinkPort + 1
	listen(sinkPort, sink)
	listen(sourcePort, source)

	port := sourcePort
	if w.up {
		port = sinkPort
	}
	var conn *gonet.TCPConn
	dialStarted := time.Now()
	perfRole("gvisor", func() {
		dialing, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		var err error
		conn, err = gonet.DialTCPWithBind(dialing, link.app.stack, tcpip.FullAddress{}, tcpip.FullAddress{
			NIC: link.app.nic, Addr: address, Port: port,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("TCP through the path: %v", err)
		}
	})
	dialed := time.Since(dialStarted)
	_ = conn.SetDeadline(deadline)
	var transfer sync.WaitGroup
	if w.up {
		perfGo(&transfer, "gvisor", func() { source(conn) })
	} else {
		perfGo(&transfer, "gvisor", func() { sink(conn) })
	}

	// Probes travel in the direction of the data.
	var delays perfDelays
	var probing sync.WaitGroup
	stopProbes, quitProbes := make(chan struct{}), make(chan struct{})
	inject, raw := link.probeDown, link.app.raw
	if w.up {
		inject, raw = link.probeUp, link.server.raw
	}
	var measuring atomic.Bool
	var probesSent atomic.Int64
	if w.probes {
		perfGo(&probing, "harness", func() {
			for {
				select {
				case <-quitProbes:
					return
				case packet := <-raw:
					now := time.Since(perfEpoch)
					if kind, measured, _, sent, ok := perfParse(packet); ok && kind == perfKindProbe && measured {
						delays.received++
						delays.samples = append(delays.samples, now-sent)
					}
				}
			}
		})
		perfGo(&probing, "harness", func() {
			probe := make([]byte, perfProbeSize)
			tick := time.NewTicker(perfProbeGap)
			defer tick.Stop()
			for sequence := uint64(1); ; sequence++ {
				select {
				case <-stopProbes:
					return
				case <-tick.C:
				}
				counts := measuring.Load()
				perfPacket(probe, w.up, perfKindProbe, counts, sequence, time.Now())
				if !inject(probe, stopProbes) {
					return
				}
				if counts {
					probesSent.Add(1)
				}
			}
		})
	}

	sender := link.server.stack
	if w.up {
		sender = link.app.stack
	}
	time.Sleep(w.warm)
	var before perfSnapshot
	var gauges *perfGauges
	if link.env != nil {
		before = link.env.snapshot()
		gauges = link.env.gauges()
	}
	statsBefore := sender.Stats().TCP
	retransmitsBefore, timeoutsBefore, fastBefore, segmentsBefore := statsBefore.Retransmits.Value(), statsBefore.Timeouts.Value(),
		statsBefore.FastRetransmit.Value(), statsBefore.SegmentsSent.Value()
	order := &link.toApp
	if w.up {
		order = &link.toServer
	}
	arrivedBefore, lateBefore, holesBefore := order.segments.Load(), order.late.Load(), order.holes.Load()
	measuring.Store(true)
	from, bytesFrom := time.Now(), received.Load()
	cpuFrom := perfCPU()
	var series []float64
	lastAt, lastBytes := from, bytesFrom
	end := from.Add(w.measure)
	for time.Now().Before(end) {
		time.Sleep(min(500*time.Millisecond, time.Until(end)))
		now, bytes := time.Now(), received.Load()
		if span := now.Sub(lastAt).Seconds(); span > 0.2 {
			series = append(series, perfRound(float64(bytes-lastBytes)*8/span/1e6, 1))
			lastAt, lastBytes = now, bytes
		}
		if w.limit > 0 && bytes-bytesFrom >= w.limit {
			break
		}
	}
	to, bytesTo := time.Now(), received.Load()
	cpu := perfCPU() - cpuFrom
	measuring.Store(false)
	statsAfter := sender.Stats().TCP
	r := perfResult{}
	// The sender's congestion state at the end: a small ssthresh with a
	// loss-free path means slow start ended early (HyStart).
	if info, ok := perfTCPState(sender); ok {
		r["tcp_cwnd_pkts"] = info.SndCwnd
		r["tcp_ssthresh_pkts"] = info.SndSsthresh
		r["tcp_srtt_ms"] = perfMs(info.RTT)
	}
	var after perfSnapshot
	if link.env != nil {
		after = link.env.snapshot()
		gauges.finish(r)
	}
	close(stopProbes)
	// Probes in flight.
	time.Sleep(300*time.Millisecond + 2*(link.path.up.delay+link.path.down.delay))
	close(quitProbes)
	probing.Wait()
	close(closing)
	conn.Close()
	transfer.Wait()
	stopServing()

	elapsed := to.Sub(from).Seconds()
	link.path.describe(r)
	if link.env == nil {
		r["carrier"] = "direct"
		r["level"] = "-"
	}
	r["workload"] = "w2"
	r["dir"] = map[bool]string{true: "up", false: "down"}[w.up]
	r["seconds"] = perfRound(elapsed, 2)
	r["bytes"] = bytesTo - bytesFrom
	r["total_bytes"] = bytesTo
	r["goodput_mbit"] = perfRound(float64(bytesTo-bytesFrom)*8/elapsed/1e6, 2)
	r["series_mbit"] = series
	r["dial_ms"] = perfMs(dialed)
	r["tcp_retransmits"] = statsAfter.Retransmits.Value() - retransmitsBefore
	r["tcp_timeouts"] = statsAfter.Timeouts.Value() - timeoutsBefore
	r["tcp_fast_retx"] = statsAfter.FastRetransmit.Value() - fastBefore
	r["tcp_segments_sent"] = statsAfter.SegmentsSent.Value() - segmentsBefore
	// What reached the receiving stack: data segments, those that came after
	// later data (retransmitted or reordered) and the holes they filled.
	r["inner_segments_arrived"] = order.segments.Load() - arrivedBefore
	r["inner_late_arrivals"] = order.late.Load() - lateBefore
	r["inner_holes"] = order.holes.Load() - holesBefore
	if segments := statsAfter.SegmentsSent.Value() - segmentsBefore; segments > 0 {
		r["tcp_retx_pct"] = perfRound(100*float64(statsAfter.Retransmits.Value()-retransmitsBefore)/float64(segments), 2)
	}
	if link.env != nil {
		// Inner packets: about one per 1240-byte segment plus the ACKs.
		after.since(before, uint64(bytesTo-bytesFrom)/1240, r)
		link.env.finish(r)
	} else {
		r["cpu_cores"] = perfRound(cpu.Seconds()/elapsed, 2)
		for i, pipe := range link.pipes {
			pipe.stats([]string{"path_up", "path_down"}[i], r)
		}
	}
	if w.probes {
		delays.sent = int(probesSent.Load())
		delays.report("probe_", r)
	}
	return r
}
