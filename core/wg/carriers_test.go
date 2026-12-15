package wg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.zx2c4.com/wireguard/conn"
)

// failoverCarrier is a fake carrier whose relay answers probes in memory.
type failoverCarrier struct {
	carrierKind Carrier
	codec       *cuventransport.Codec
	features    cuventransport.RelayFeatures
	incoming    chan []byte
	closed      chan struct{}
	closeOnce   sync.Once
	// silent drops every envelope, like a black hole.
	silent atomic.Bool
	// pathProbes counts probeNow calls (outage_probe_test.go).
	pathProbes atomic.Int64
	received   atomic.Uint64
	// sent, lost, missing, the bytes and the RTTs feed the throttle
	// controller; zero RTTs read as 10 ms.
	sent, lost, missing      atomic.Uint64
	bytesSent, bytesReceived atomic.Uint64
	srtt, minRTT             atomic.Int64
	// migratable makes migrate succeed; migrateTimes records every call.
	migratable   atomic.Bool
	migrateMu    sync.Mutex
	migrateTimes []time.Time
	// lateWrites counts writes attempted after Close; the carrier refuses
	// them, as every real carrier does.
	lateWrites atomic.Int32
	writes     atomic.Int64
}

func newFailoverCarrier(t *testing.T, kind Carrier, features cuventransport.RelayFeatures) *failoverCarrier {
	t.Helper()
	codec, err := cuventransport.NewCodecVersion(make32(9), cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	return &failoverCarrier{
		carrierKind: kind, codec: codec, features: features,
		incoming: make(chan []byte, 64), closed: make(chan struct{}),
	}
}

func (c *failoverCarrier) kind() Carrier { return c.carrierKind }

func (c *failoverCarrier) readPacket() ([]byte, error) {
	select {
	case <-c.closed:
		return nil, net.ErrClosed
	case packet := <-c.incoming:
		return packet, nil
	}
}

func (c *failoverCarrier) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *failoverCarrier) writePacket(envelope []byte) error {
	if c.isClosed() {
		c.lateWrites.Add(1)
		return net.ErrClosed
	}
	c.writes.Add(1)
	c.sent.Add(1)
	if c.silent.Load() {
		return nil
	}
	kind, payload, err := c.codec.Open(cuventransport.ClientToServer, envelope)
	if err != nil {
		return nil
	}
	if kind == cuventransport.Probe {
		reply, err := c.codec.Seal(cuventransport.ServerToClient, cuventransport.ProbeAck, payload)
		if err == nil {
			c.received.Add(1)
			select {
			case c.incoming <- reply:
			default:
			}
		}
	}
	return nil
}

func (c *failoverCarrier) writeCover([]byte) bool { return false }
func (c *failoverCarrier) maxEnvelope() int       { return cuventransport.MaxDatagramSize }
func (c *failoverCarrier) stats() carrierStats {
	srtt, minRTT := time.Duration(c.srtt.Load()), time.Duration(c.minRTT.Load())
	if srtt == 0 {
		srtt = 10 * time.Millisecond
	}
	if minRTT == 0 {
		minRTT = 10 * time.Millisecond
	}
	return carrierStats{
		srtt: srtt, minRTT: minRTT,
		packetsSent: c.sent.Load(), packetsLost: c.lost.Load(),
		packetsReceived: c.received.Load(), packetsMissing: c.missing.Load(),
		bytesSent: c.bytesSent.Load(), bytesReceived: c.bytesReceived.Load(),
	}
}
func (c *failoverCarrier) packetsReceived() uint64 { return c.received.Load() }
func (c *failoverCarrier) relayFeatures() cuventransport.RelayFeatures {
	return c.features
}
func (c *failoverCarrier) migrate(context.Context, netpath.Hint) error {
	c.migrateMu.Lock()
	c.migrateTimes = append(c.migrateTimes, time.Now())
	c.migrateMu.Unlock()
	if !c.migratable.Load() {
		return netpath.ErrMigrationUnsupported
	}
	return nil
}

func (c *failoverCarrier) migrations() []time.Time {
	c.migrateMu.Lock()
	defer c.migrateMu.Unlock()
	return append([]time.Time(nil), c.migrateTimes...)
}
func (c *failoverCarrier) done() <-chan struct{} { return c.closed }
func (c *failoverCarrier) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// failoverPending authorizes a fake carrier, or rejects it.
type failoverPending struct {
	carrier *failoverCarrier
	reject  bool
}

func (p failoverPending) authorize(context.Context) (carrierConn, *cuventransport.Codec, error) {
	if p.reject {
		_ = p.carrier.Close()
		return nil, nil, fmt.Errorf("test relay rejected the carrier: %w", ErrRelayRejected)
	}
	return p.carrier, p.carrier.codec, nil
}

func (p failoverPending) abandon() { _ = p.carrier.Close() }

// failoverBehavior is how one fake carrier kind answers.
type failoverBehavior struct {
	blackhole  bool // phase 1 never finishes
	fail       bool // phase 1 fails at once
	reject     bool // phase 2 is rejected
	migratable bool // the carrier can move to a new source port
	features   cuventransport.RelayFeatures
}

// failoverDialers fakes both carriers; behaviors change during a test.
type failoverDialers struct {
	t        *testing.T
	mu       sync.Mutex
	quic     failoverBehavior
	tcp      failoverBehavior
	dials    map[Carrier]int
	dialTime map[Carrier][]time.Time
	carriers []*failoverCarrier
}

func newFailoverDialers(t *testing.T) *failoverDialers {
	return &failoverDialers{t: t, dials: map[Carrier]int{}, dialTime: map[Carrier][]time.Time{}}
}

func (d *failoverDialers) set(kind Carrier, behavior failoverBehavior) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if kind == CarrierHTTPS3 {
		d.quic = behavior
	} else {
		d.tcp = behavior
	}
}

func (d *failoverDialers) count(kind Carrier) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials[kind]
}

func (d *failoverDialers) times(kind Carrier) []time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Time(nil), d.dialTime[kind]...)
}

func (d *failoverDialers) dial(kind Carrier) func(context.Context, netip.AddrPort, netpath.Hint) (pendingCarrier, error) {
	return func(ctx context.Context, _ netip.AddrPort, _ netpath.Hint) (pendingCarrier, error) {
		d.mu.Lock()
		behavior := d.tcp
		if kind == CarrierHTTPS3 {
			behavior = d.quic
		}
		d.dials[kind]++
		d.dialTime[kind] = append(d.dialTime[kind], time.Now())
		d.mu.Unlock()
		switch {
		case behavior.blackhole:
			<-ctx.Done()
			return nil, ctx.Err()
		case behavior.fail:
			return nil, errors.New("test carrier failed")
		}
		carrier := newFailoverCarrier(d.t, kind, behavior.features)
		carrier.migratable.Store(behavior.migratable)
		d.mu.Lock()
		d.carriers = append(d.carriers, carrier)
		d.mu.Unlock()
		return failoverPending{carrier: carrier, reject: behavior.reject}, nil
	}
}

// all returns every carrier dialed so far, in order.
func (d *failoverDialers) all() []*failoverCarrier {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*failoverCarrier(nil), d.carriers...)
}

func (d *failoverDialers) dialers() carrierDialers {
	return carrierDialers{quic: d.dial(CarrierHTTPS3), tcp: d.dial(CarrierTCP)}
}

// failoverManager returns a manager for HTTPS/3 and TCP with fake dialers
// and a receive loop standing in for wireguard-go.
func failoverManager(t *testing.T, d *failoverDialers, health healthConfig) *carrierManager {
	t.Helper()
	endpoint := netip.MustParseAddrPort("127.0.0.1:443")
	m := newCarrierManager(endpoint.String(), []netip.AddrPort{endpoint}, netpath.Hint{}, NewSessionCaches(), health)
	m.allowed[CarrierHTTPS3], m.allowed[CarrierTCP] = true, true
	m.dial = d.dialers()
	closed := make(chan struct{})
	label := &conn.StdNetEndpoint{AddrPort: endpoint}
	var loop sync.WaitGroup
	loop.Go(func() {
		packets := [][]byte{make([]byte, 2048)}
		sizes, endpoints := make([]int, 1), make([]conn.Endpoint, 1)
		for {
			if _, err := m.receive(closed, label, packets, sizes, endpoints); err != nil {
				return
			}
		}
	})
	t.Cleanup(func() {
		close(closed)
		loop.Wait()
		m.shutdown()
	})
	return m
}

func failoverHealth() healthConfig {
	health := defaultHealth
	health.outage = 2 * time.Second
	health.upgradeAfter = 200 * time.Millisecond
	health.healthyAfter = time.Hour
	health.throttleWindow = 100 * time.Millisecond
	return health
}

func TestCarrierRaceQUICBlackholed(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{blackhole: true})
	m := failoverManager(t, d, failoverHealth())
	start := time.Now()
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if ac.conn.kind() != CarrierTCP {
		t.Fatalf("won with %v", ac.conn.kind())
	}
	// TCP waits its head start, max(300 ms, 3·SRTT) × U[0.75, 1.25].
	if elapsed < 225*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("TCP won after %v", elapsed)
	}
	if !m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatal("QUIC was not marked impaired on this network")
	}
	// The next race starts TCP at once.
	start = time.Now()
	ac2, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil || ac2.conn.kind() != CarrierTCP || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("second race: %v, %v after %v", ac2, err, time.Since(start))
	}
	if d.count(CarrierHTTPS3) != 1 {
		t.Fatalf("QUIC dialed %d times, want 1", d.count(CarrierHTTPS3))
	}
}

func TestCarrierRacePrefersQUIC(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil || ac.conn.kind() != CarrierHTTPS3 {
		t.Fatalf("race: %v, %v", ac, err)
	}
	time.Sleep(500 * time.Millisecond)
	if n := d.count(CarrierTCP); n != 0 {
		t.Fatalf("TCP dialed %d times although QUIC won within the head start", n)
	}
}

func TestCarrierTCPUnsupported(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	d.set(CarrierHTTPS3, failoverBehavior{fail: true})
	d.set(CarrierTCP, failoverBehavior{features: cuventransport.RelayFeatures{Present: true, TCP: false}})
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil || ac.conn.kind() != CarrierTCP {
		t.Fatalf("race: %v, %v", ac, err)
	}
	if !m.caches.memory.tcpUnsupported(time.Now()) {
		t.Fatal("tcp=0 did not mark TCP unsupported")
	}
	// Without TCP, only QUIC is tried; tcp=1 on HTTP/3 clears the memory.
	d.set(CarrierHTTPS3, failoverBehavior{features: cuventransport.RelayFeatures{Present: true, TCP: true}})
	tcpDials := d.count(CarrierTCP)
	ac, err = m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil || ac.conn.kind() != CarrierHTTPS3 {
		t.Fatalf("race: %v, %v", ac, err)
	}
	if d.count(CarrierTCP) != tcpDials {
		t.Fatal("TCP was dialed while unsupported")
	}
	if m.caches.memory.tcpUnsupported(time.Now()) {
		t.Fatal("tcp=1 did not clear the memory")
	}
	// A TCP rejection while QUIC authorizes marks it unsupported for an hour.
	m.caches.memory.setImpaired(netpath.Hint{}.Key(), true)
	d.set(CarrierTCP, failoverBehavior{reject: true})
	d.set(CarrierHTTPS3, failoverBehavior{})
	ac, err = m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil || ac.conn.kind() != CarrierHTTPS3 {
		t.Fatalf("race: %v, %v", ac, err)
	}
	if !m.caches.memory.tcpUnsupported(time.Now().Add(59*time.Minute)) || m.caches.memory.tcpUnsupported(time.Now().Add(61*time.Minute)) {
		t.Fatal("a TCP rejection did not mark TCP unsupported for one hour")
	}
}

func TestCarrierRejectedEverywhere(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{reject: true})
	d.set(CarrierTCP, failoverBehavior{reject: true})
	m := failoverManager(t, d, failoverHealth())
	if _, err := m.connectAny(t.Context(), netpath.Hint{}, false); !errors.Is(err, ErrRelayRejected) {
		t.Fatalf("race returned %v", err)
	}
}

// runSupervisor installs a first carrier and supervises until the test ends.
func runSupervisor(t *testing.T, m *carrierManager) (failures chan error) {
	t.Helper()
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil {
		t.Fatal(err)
	}
	m.install(ac, swapFirst)
	failures = make(chan error, 1)
	m.fail = func(err error) { failures <- err }
	ctx, cancel := context.WithCancel(context.Background())
	var supervisor sync.WaitGroup
	supervisor.Go(func() { m.supervise(ctx) })
	t.Cleanup(func() {
		cancel()
		supervisor.Wait()
	})
	return failures
}

func waitFor(t *testing.T, limit time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCarrierUpgradeBackToQUIC(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{fail: true})
	m := failoverManager(t, d, failoverHealth())
	runSupervisor(t, m)
	if m.carrier() != CarrierTCP {
		t.Fatalf("started on %v", m.carrier())
	}
	d.set(CarrierHTTPS3, failoverBehavior{})
	waitFor(t, 3*time.Second, "the upgrade to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
	if m.reconnects.Load() != 0 || m.fallbacks.Load() != 0 {
		t.Fatalf("upgrade counted %d reconnects, %d fallbacks", m.reconnects.Load(), m.fallbacks.Load())
	}
}

// A QUIC carrier that succeeds and then fails again within healthyAfter
// sends the tunnel back to TCP, and each upgrade attempt waits longer.
func TestCarrierUpgradeBackoffGrows(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{fail: true})
	m := failoverManager(t, d, failoverHealth())
	runSupervisor(t, m)
	// Every upgrade succeeds, and every QUIC carrier dies soon after.
	d.set(CarrierHTTPS3, failoverBehavior{})
	stop := make(chan struct{})
	var killer sync.WaitGroup
	killer.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if ac := m.current.Load(); ac != nil && ac.conn.kind() == CarrierHTTPS3 {
				time.Sleep(50 * time.Millisecond)
				// QUIC degrades: the next race finds it failing.
				d.set(CarrierHTTPS3, failoverBehavior{fail: true})
				_ = ac.conn.Close()
				time.Sleep(100 * time.Millisecond)
				d.set(CarrierHTTPS3, failoverBehavior{})
			}
		}
	})
	time.Sleep(3 * time.Second)
	close(stop)
	killer.Wait()
	// The first QUIC attempt was at startup; the others are upgrades.
	upgrades := d.times(CarrierHTTPS3)[1:]
	if len(upgrades) < 3 {
		t.Fatalf("only %d upgrade attempts", len(upgrades))
	}
	if m.fallbacks.Load() == 0 {
		t.Fatal("no fallback to TCP was counted")
	}
	// No flapping: the gap between upgrade attempts grows.
	for i := 2; i < len(upgrades); i++ {
		if previous, gap := upgrades[i-1].Sub(upgrades[i-2]), upgrades[i].Sub(upgrades[i-1]); gap <= previous {
			t.Fatalf("upgrade gap %v after %v: the backoff does not grow", gap, previous)
		}
	}
}

func TestCarrierOutageBudget(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	failures := runSupervisor(t, m)
	d.set(CarrierHTTPS3, failoverBehavior{reject: true})
	d.set(CarrierTCP, failoverBehavior{reject: true})
	start := time.Now()
	_ = m.current.Load().conn.Close()
	select {
	case err := <-failures:
		if !errors.Is(err, ErrRelayRejected) || !errors.Is(err, errRelayClosed) {
			t.Fatalf("tunnel failed with %v", err)
		}
		if elapsed := time.Since(start); elapsed < 2*time.Second || elapsed > 5*time.Second {
			t.Fatalf("tunnel failed after %v, want the 2 s budget", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the outage budget did not fail the tunnel")
	}

	// A pause without a usable path does not spend the budget.
	d2 := newFailoverDialers(t)
	m2 := failoverManager(t, d2, failoverHealth())
	failures2 := runSupervisor(t, m2)
	if !m2.networkChanged(netpath.Hint{Available: false}) {
		t.Fatal("NetworkChanged without a path returned false")
	}
	d2.set(CarrierHTTPS3, failoverBehavior{fail: true})
	d2.set(CarrierTCP, failoverBehavior{fail: true})
	_ = m2.current.Load().conn.Close()
	select {
	case err := <-failures2:
		t.Fatalf("tunnel failed while no path was usable: %v", err)
	case <-time.After(3 * time.Second):
	}
	d2.set(CarrierHTTPS3, failoverBehavior{})
	m2.networkChanged(netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi})
	waitFor(t, 3*time.Second, "the reconnect", func() bool { return m2.carrier() == CarrierHTTPS3 })
	if m2.reconnects.Load() != 1 {
		t.Fatalf("%d reconnects, want 1", m2.reconnects.Load())
	}
}

// The level 2 delay line releases packets through coverLink.sendData while
// carriers are swapped; a write never reaches a carrier after its Close.
func TestSendDataRacesSwaps(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	first, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil {
		t.Fatal(err)
	}
	m.install(first, swapFirst)
	stop := make(chan struct{})
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			payload := make([]byte, 200)
			for {
				select {
				case <-stop:
					return
				default:
				}
				m.sendData(payload)
				_, _ = m.sendCover([]byte{0}, 100)
				_ = m.maxDataLen()
			}
		})
	}
	var carriers []*failoverCarrier
	for range 50 {
		carrier := newFailoverCarrier(t, CarrierHTTPS3, cuventransport.RelayFeatures{})
		carriers = append(carriers, carrier)
		m.install(&activeCarrier{conn: carrier, codec: carrier.codec}, swapReconnect)
		time.Sleep(time.Millisecond)
		// A carrier that dies is retired at once.
		if ac := m.current.Load(); ac != nil && len(carriers)%5 == 0 {
			if m.current.CompareAndSwap(ac, nil) {
				_ = ac.conn.Close()
				m.retire(ac, 0)
			}
		}
	}
	close(stop)
	workers.Wait()
	// Only a carrier retired at once can see a write that loaded it just
	// before the swap; one replaced while alive stays open for retireDelay,
	// far longer than any write that loaded it.
	for i, carrier := range carriers {
		if n := carrier.lateWrites.Load(); n != 0 && (i+1)%5 != 0 {
			t.Fatalf("carrier %d saw %d writes after Close", i, n)
		}
	}
	if m.reconnects.Load() != 50 {
		t.Fatalf("%d reconnects counted", m.reconnects.Load())
	}
}
