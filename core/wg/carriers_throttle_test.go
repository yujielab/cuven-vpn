package wg

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// throttleHealth shortens the controller's durations for the fake carriers;
// verdicts outlive every test unless a test shortens them.
func throttleHealth() healthConfig {
	health := failoverHealth()
	health.switchDwell = 400 * time.Millisecond
	health.trialWindow = 300 * time.Millisecond
	health.verdictBase = time.Minute
	health.verdictMax = time.Hour
	return health
}

// pathTick is what the fake path adds to the carrier in use every 5 ms,
// beside one Data envelope sent through the manager.
type pathTick struct {
	sent, lost, received, missing uint64
	// bytes is added in each direction.
	bytes        uint64
	srtt, minRTT time.Duration
}

// clean is a loss-free tick at a 20 ms RTT.
func clean(bytes uint64) pathTick {
	return pathTick{sent: 50, received: 50, bytes: bytes, srtt: 20 * time.Millisecond, minRTT: 20 * time.Millisecond}
}

// drivePath sends through m every 5 ms and applies profile's tick to the
// carrier in use, until the test ends.
func drivePath(t *testing.T, m *carrierManager, profile func(c *failoverCarrier) pathTick) {
	t.Helper()
	stop := make(chan struct{})
	var driver sync.WaitGroup
	driver.Go(func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		payload := make([]byte, 100)
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			ac := m.current.Load()
			if ac == nil {
				continue
			}
			c := ac.conn.(*failoverCarrier)
			m.sendData(payload)
			tick := profile(c)
			c.sent.Add(tick.sent)
			c.lost.Add(tick.lost)
			c.received.Add(tick.received)
			c.missing.Add(tick.missing)
			c.bytesSent.Add(tick.bytes)
			c.bytesReceived.Add(tick.bytes)
			c.srtt.Store(int64(tick.srtt))
			c.minRTT.Store(int64(tick.minRTT))
		}
	})
	t.Cleanup(func() {
		close(stop)
		driver.Wait()
	})
}

// byKind returns quic's tick on HTTPS/3 and tcp's on TCP.
func byKind(quic, tcp pathTick) func(*failoverCarrier) pathTick {
	return func(c *failoverCarrier) pathTick {
		if c.kind() == CarrierTCP {
			return tcp
		}
		return quic
	}
}

// uploadLoss is a QUIC tick with 20 % of the packets lost.
func uploadLoss(bytes uint64) pathTick {
	tick := clean(bytes)
	tick.lost = 10
	return tick
}

func quicCarriers(d *failoverDialers) []*failoverCarrier {
	var quic []*failoverCarrier
	for _, c := range d.all() {
		if c.kind() == CarrierHTTPS3 {
			quic = append(quic, c)
		}
	}
	return quic
}

func verdictOf(m *carrierManager) (verdictKind, int) {
	return m.caches.memory.lastVerdict(netpath.Hint{}.Key())
}

// 20 % upload loss with a TCP three times as fast: the controller first moves
// QUIC to a new source port, which does not help, then runs a TCP A/B and
// keeps TCP. (This replaces the 20 % loss detector's TestCarrierThrottleTrial.)
func TestCarrierThrottleTrial(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
	waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	if m.carrier() != CarrierTCP || m.fallbacks.Load() != 1 || !m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatalf("carrier %v, fallbacks %d, impaired %v", m.carrier(), m.fallbacks.Load(), m.caches.memory.impaired(netpath.Hint{}.Key()))
	}
	quic := quicCarriers(d)
	if len(quic) != 1 || len(quic[0].migrations()) != 1 || m.migrations.Load() != 1 {
		t.Fatalf("%d QUIC carriers; %d migrations counted", len(quic), m.migrations.Load())
	}
	if n := d.count(CarrierTCP); n != 1 {
		t.Fatalf("TCP dialed %d times", n)
	}
	// TCP stays: the upgrade waits until the verdict expires.
	time.Sleep(time.Second)
	if m.carrier() != CarrierTCP || d.count(CarrierHTTPS3) != 1 {
		t.Fatalf("carrier %v after the verdict; QUIC dialed %d times", m.carrier(), d.count(CarrierHTTPS3))
	}
}

// 3 % of the relay's packets missing, without any upload loss, is a
// suspicion; the 20 % upload loss detector never saw it.
func TestCarrierThrottleDownloadLoss(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	quic := clean(10_000)
	quic.received, quic.missing = 97, 3
	drivePath(t, m, byKind(quic, clean(30_000)))
	waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	if m.carrier() != CarrierTCP || m.fallbacks.Load() != 1 {
		t.Fatalf("carrier %v, fallbacks %d", m.carrier(), m.fallbacks.Load())
	}
}

// A shaper: no loss, SRTT three times MinRTT under traffic.
func TestCarrierThrottleShaped(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	quic := clean(10_000)
	quic.srtt, quic.minRTT = 300*time.Millisecond, 100*time.Millisecond
	drivePath(t, m, byKind(quic, clean(30_000)))
	waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	if m.carrier() != CarrierTCP || m.fallbacks.Load() != 1 {
		t.Fatalf("carrier %v, fallbacks %d", m.carrier(), m.fallbacks.Load())
	}
}

// TCP no faster than throttled QUIC: the tunnel returns to QUIC and the
// network is marked "TCP no better", so the suspicion that continues does not
// start another A/B within verdictBase.
func TestCarrierThrottleTCPNoBetter(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	drivePath(t, m, byKind(uploadLoss(10_000), clean(10_000)))
	waitFor(t, 15*time.Second, "a TCP no better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPNoBetter
	})
	waitFor(t, 5*time.Second, "the return to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
	// Five more dwells of suspicion.
	time.Sleep(2 * time.Second)
	if n := d.count(CarrierTCP); n != 1 {
		t.Fatalf("TCP dialed %d times, want one A/B", n)
	}
	if kind, count := verdictOf(m); kind != verdictTCPNoBetter || count != 1 || m.carrier() != CarrierHTTPS3 || m.fallbacks.Load() != 1 {
		t.Fatalf("verdict %v×%d, carrier %v, fallbacks %d", kind, count, m.carrier(), m.fallbacks.Load())
	}
	if m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatal("a TCP no better verdict marked the network impaired")
	}
	// Neither QUIC carrier can migrate: the controller tried each once, not
	// once per suspect window.
	for i, quic := range quicCarriers(d) {
		if n := len(quic.migrations()); n != 1 {
			t.Fatalf("QUIC carrier %d: %d migrate calls", i, n)
		}
	}
}

// A new source port cures a per-flow policer: the windows after it are clean
// and TCP is never dialed.
func TestCarrierThrottleMigrationCures(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	drivePath(t, m, func(c *failoverCarrier) pathTick {
		if len(c.migrations()) > 0 {
			return clean(10_000)
		}
		return uploadLoss(10_000)
	})
	waitFor(t, 15*time.Second, "the migration", func() bool { return m.migrations.Load() == 1 })
	time.Sleep(2 * time.Second)
	if n := d.count(CarrierTCP); n != 0 || m.migrations.Load() != 1 || m.carrier() != CarrierHTTPS3 {
		t.Fatalf("TCP dialed %d times, %d migrations, carrier %v", n, m.migrations.Load(), m.carrier())
	}
}

// A clean path under traffic (0.5 % loss each way, SRTT = MinRTT) stays as
// it is for many windows.
func TestCarrierThrottleCleanPath(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	tick := pathTick{sent: 200, lost: 1, received: 199, missing: 1, bytes: 30_000,
		srtt: 40 * time.Millisecond, minRTT: 40 * time.Millisecond}
	drivePath(t, m, byKind(tick, tick))
	time.Sleep(3 * time.Second) // 30 windows, 7 dwells
	quic := quicCarriers(d)
	if len(quic) != 1 || len(quic[0].migrations()) != 0 || d.count(CarrierTCP) != 0 {
		t.Fatalf("%d QUIC carriers, %d migrations, %d TCP dials", len(quic), m.migrations.Load(), d.count(CarrierTCP))
	}
}

// Windows below 300 packets in each direction do not count, whatever their
// loss or RTT.
func TestCarrierThrottleFewPackets(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	// Two packets sent (one of them lost) and one received (and one missing)
	// per 5 ms tick: under 300 unless a 100 ms window lasts 500 ms.
	tick := pathTick{sent: 1, lost: 1, received: 1, missing: 1, bytes: 3000,
		srtt: 300 * time.Millisecond, minRTT: 100 * time.Millisecond}
	drivePath(t, m, byKind(tick, clean(30_000)))
	time.Sleep(3 * time.Second)
	quic := quicCarriers(d)
	if len(quic) != 1 || len(quic[0].migrations()) != 0 || d.count(CarrierTCP) != 0 {
		t.Fatalf("%d QUIC carriers, %d migrations, %d TCP dials", len(quic), m.migrations.Load(), d.count(CarrierTCP))
	}
}

// No remedy comes within switchDwell of a carrier change or of the previous
// remedy, although the suspicion holds from the start.
func TestCarrierThrottleDwell(t *testing.T) {
	health := throttleHealth()
	health.switchDwell = time.Second
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, health)
	runSupervisor(t, m)
	installed := time.Unix(0, m.changedAt.Load())
	drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
	waitFor(t, 15*time.Second, "the TCP A/B", func() bool { return d.count(CarrierTCP) == 1 })
	migrated := quicCarriers(d)[0].migrations()
	if len(migrated) != 1 {
		t.Fatalf("%d migrations", len(migrated))
	}
	if gap := migrated[0].Sub(installed); gap < health.switchDwell {
		t.Fatalf("migrated %v after the install", gap)
	}
	if gap := d.times(CarrierTCP)[0].Sub(migrated[0]); gap < health.switchDwell {
		t.Fatalf("TCP A/B %v after the migration", gap)
	}
	// The TCP A/B was a carrier change too: no TCP no better return (and
	// no other remedy) comes before its trial ends.
	waitFor(t, 15*time.Second, "a verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind != verdictNone
	})
}

// After a TCP better verdict expires the tunnel returns to QUIC; a suspicion
// within healthyAfter sends it straight back to TCP without a new A/B, and
// the verdict count doubles its life.
func TestCarrierThrottleRelapse(t *testing.T) {
	health := throttleHealth()
	health.switchDwell = 300 * time.Millisecond
	health.verdictBase = 700 * time.Millisecond
	d := newFailoverDialers(t)
	m := failoverManager(t, d, health)
	runSupervisor(t, m)
	drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
	waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	network := netpath.Hint{}.Key()
	trialAt := func() time.Time {
		m.caches.memory.mu.Lock()
		defer m.caches.memory.mu.Unlock()
		return m.caches.memory.verdicts[network].trialAt
	}
	first := trialAt()
	waitFor(t, 15*time.Second, "the relapse", func() bool {
		_, count := verdictOf(m)
		return count == 2
	})
	if kind, _ := verdictOf(m); kind != verdictTCPBetter || !trialAt().Equal(first) {
		t.Fatalf("verdict %v; A/B at %v, then %v", kind, first, trialAt())
	}
	if d.count(CarrierHTTPS3) != 2 || d.count(CarrierTCP) != 2 || m.fallbacks.Load() != 2 {
		t.Fatalf("QUIC dialed %d, TCP %d times; %d fallbacks", d.count(CarrierHTTPS3), d.count(CarrierTCP), m.fallbacks.Load())
	}
	if m.carrier() != CarrierTCP {
		t.Fatalf("relapsed to %v", m.carrier())
	}
}

// A healthy QUIC period after the upgrade clears the network's verdicts.
func TestCarrierThrottleHealthyResets(t *testing.T) {
	health := throttleHealth()
	health.verdictBase = 500 * time.Millisecond
	health.healthyAfter = 500 * time.Millisecond
	d := newFailoverDialers(t)
	m := failoverManager(t, d, health)
	runSupervisor(t, m)
	// Only the first QUIC carrier is throttled.
	drivePath(t, m, func(c *failoverCarrier) pathTick {
		if c.kind() == CarrierTCP {
			return clean(30_000)
		}
		if quic := quicCarriers(d); len(quic) > 0 && c == quic[0] {
			return uploadLoss(10_000)
		}
		return clean(10_000)
	})
	waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	waitFor(t, 15*time.Second, "the reset", func() bool {
		kind, count := verdictOf(m)
		return kind == verdictNone && count == 0
	})
	if m.carrier() != CarrierHTTPS3 || m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatalf("carrier %v, impaired %v", m.carrier(), m.caches.memory.impaired(netpath.Hint{}.Key()))
	}
}

// A QUIC carrier that replaces TCP through a reconnect is measured like any
// other: the sends TCP saw do not keep its windows from arming.
func TestCarrierThrottleAfterReconnect(t *testing.T) {
	// start runs the tunnel on TCP (QUIC failing at first) with traffic on
	// it, then lets QUIC connect again.
	start := func(t *testing.T) (*failoverDialers, *carrierManager) {
		health := throttleHealth()
		health.upgradeAfter = time.Hour // QUIC comes back only by reconnect
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{fail: true})
		m := failoverManager(t, d, health)
		runSupervisor(t, m)
		if m.carrier() != CarrierTCP {
			t.Fatalf("started on %v", m.carrier())
		}
		drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
		waitFor(t, 5*time.Second, "sends on TCP", func() bool { return m.sendSeen.Load() })
		time.Sleep(300 * time.Millisecond)
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		return d, m
	}
	// controlled waits for the controller on the QUIC carrier the reconnect
	// installed: a new source port, then a TCP A/B that keeps TCP.
	controlled := func(t *testing.T, d *failoverDialers, m *carrierManager, network string) {
		waitFor(t, 10*time.Second, "QUIC by reconnect", func() bool { return m.carrier() == CarrierHTTPS3 })
		waitFor(t, 15*time.Second, "a new source port", func() bool {
			quic := quicCarriers(d)
			return len(quic) == 1 && len(quic[0].migrations()) == 1
		})
		waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
			kind, _ := m.caches.memory.lastVerdict(network)
			return kind == verdictTCPBetter
		})
		if m.carrier() != CarrierTCP || m.migrations.Load() != 1 || m.fallbacks.Load() != 1 {
			t.Fatalf("carrier %v, %d migrations, %d fallbacks", m.carrier(), m.migrations.Load(), m.fallbacks.Load())
		}
	}
	t.Run("carrier death", func(t *testing.T) {
		d, m := start(t)
		// TCP dies and its TCP-first redial fails, so QUIC wins the reconnect.
		d.set(CarrierTCP, failoverBehavior{fail: true})
		_ = m.current.Load().conn.Close()
		waitFor(t, 10*time.Second, "QUIC by reconnect", func() bool { return m.carrier() == CarrierHTTPS3 })
		d.set(CarrierTCP, failoverBehavior{})
		controlled(t, d, m, netpath.Hint{}.Key())
	})
	t.Run("network change", func(t *testing.T) {
		d, m := start(t)
		// TCP cannot migrate, so the move to a new network reconnects, and
		// the race starts with QUIC there.
		wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi}
		if !m.networkChanged(wifi) {
			t.Fatal("NetworkChanged refused the new network")
		}
		controlled(t, d, m, wifi.Key())
	})
}

// The probation after a return to QUIC: a suspicion that a new source port
// cures still reaches the healthy reset, while one that persists keeps the
// network's verdicts until it ends.
func TestCarrierThrottleProbation(t *testing.T) {
	network := netpath.Hint{}.Key()
	t.Run("cured by a new source port", func(t *testing.T) {
		health := throttleHealth()
		health.switchDwell = 300 * time.Millisecond
		health.healthyAfter = 1500 * time.Millisecond
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{fail: true})
		m := failoverManager(t, d, health)
		runSupervisor(t, m)
		if m.carrier() != CarrierTCP || !m.caches.memory.impaired(network) {
			t.Fatalf("started on %v, impaired %v", m.carrier(), m.caches.memory.impaired(network))
		}
		// A per-flow policer on QUIC until its first new source port.
		drivePath(t, m, func(c *failoverCarrier) pathTick {
			switch {
			case c.kind() == CarrierTCP:
				return clean(30_000)
			case len(c.migrations()) > 0:
				return clean(10_000)
			}
			return uploadLoss(10_000)
		})
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		waitFor(t, 5*time.Second, "the upgrade to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
		waitFor(t, 15*time.Second, "the new source port", func() bool { return m.migrations.Load() == 1 })
		waitFor(t, 10*time.Second, "the healthy reset", func() bool { return !m.caches.memory.impaired(network) })
		if m.carrier() != CarrierHTTPS3 || m.migrations.Load() != 1 || d.count(CarrierTCP) != 1 {
			t.Fatalf("carrier %v, %d migrations, TCP dialed %d times", m.carrier(), m.migrations.Load(), d.count(CarrierTCP))
		}
	})
	t.Run("persistent suspicion", func(t *testing.T) {
		health := throttleHealth()
		health.switchDwell = 300 * time.Millisecond
		health.healthyAfter = time.Second
		d := newFailoverDialers(t)
		m := failoverManager(t, d, health)
		runSupervisor(t, m)
		var throttled atomic.Bool
		throttled.Store(true)
		// TCP no faster than throttled QUIC.
		drivePath(t, m, func(c *failoverCarrier) pathTick {
			if c.kind() == CarrierHTTPS3 && throttled.Load() {
				return uploadLoss(10_000)
			}
			return clean(10_000)
		})
		waitFor(t, 15*time.Second, "a TCP no better verdict", func() bool {
			kind, _ := verdictOf(m)
			return kind == verdictTCPNoBetter
		})
		waitFor(t, 5*time.Second, "the return to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
		// Three healthyAfter of suspicion on QUIC: no healthy reset.
		time.Sleep(3 * health.healthyAfter)
		if kind, count := verdictOf(m); kind != verdictTCPNoBetter || count != 1 {
			t.Fatalf("verdict %v×%d during the suspicion", kind, count)
		}
		// The suspicion ends: healthyAfter later, the verdicts are forgotten.
		throttled.Store(false)
		waitFor(t, 10*time.Second, "the healthy reset", func() bool {
			kind, count := verdictOf(m)
			return kind == verdictNone && count == 0
		})
		if m.carrier() != CarrierHTTPS3 || d.count(CarrierTCP) != 1 {
			t.Fatalf("carrier %v, TCP dialed %d times", m.carrier(), d.count(CarrierTCP))
		}
	})
}

// The controller leaves the last of netpath.MaxPaths sockets for a network
// change: 仅 HTTPS/3 under a suspicion that new source ports do not cure.
func TestCarrierThrottleKeepsAPath(t *testing.T) {
	health := throttleHealth()
	health.switchDwell = 200 * time.Millisecond
	health.verdictBase = 200 * time.Millisecond
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, health)
	m.allowed[CarrierTCP] = false
	m.setCarriers([]Carrier{CarrierHTTPS3})
	runSupervisor(t, m)
	drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
	waitFor(t, 15*time.Second, "the controller's new source ports", func() bool {
		return m.migrations.Load() == controllerMigrations
	})
	time.Sleep(time.Second) // five more dwells of suspicion
	if n := m.migrations.Load(); n != controllerMigrations {
		t.Fatalf("%d migrations, want %d", n, controllerMigrations)
	}
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi}
	if !m.networkChanged(wifi) {
		t.Fatal("NetworkChanged refused the new network")
	}
	waitFor(t, 5*time.Second, "the network change's migration", func() bool {
		return m.migrations.Load() == controllerMigrations+1
	})
	quic := quicCarriers(d)
	if len(quic) != 1 || len(quic[0].migrations()) != controllerMigrations+1 || m.reconnects.Load() != 0 {
		t.Fatalf("%d QUIC carriers, %d migrate calls, %d reconnects", len(quic), len(quic[0].migrations()), m.reconnects.Load())
	}
}

// 优先 TCP: the race dials TCP alone, QUIC only when TCP fails, and the
// supervisor returns to TCP once it works again.
func TestCarrierPreferTCP(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	m.setCarriers([]Carrier{CarrierTCP, CarrierHTTPS3})
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil || ac.conn.kind() != CarrierTCP {
		t.Fatalf("race: %v, %v", ac, err)
	}
	time.Sleep(500 * time.Millisecond)
	if n := d.count(CarrierHTTPS3); n != 0 {
		t.Fatalf("QUIC dialed %d times although TCP works", n)
	}

	d2 := newFailoverDialers(t)
	d2.set(CarrierTCP, failoverBehavior{fail: true})
	m2 := failoverManager(t, d2, failoverHealth())
	m2.setCarriers([]Carrier{CarrierTCP, CarrierHTTPS3})
	runSupervisor(t, m2)
	if m2.carrier() != CarrierHTTPS3 {
		t.Fatalf("started on %v with TCP failing", m2.carrier())
	}
	if tcp, quic := d2.times(CarrierTCP), d2.times(CarrierHTTPS3); len(tcp) != 1 || len(quic) != 1 || quic[0].Before(tcp[0]) {
		t.Fatalf("TCP dialed at %v, QUIC at %v", tcp, quic)
	}
	d2.set(CarrierTCP, failoverBehavior{})
	waitFor(t, 5*time.Second, "the return to TCP", func() bool { return m2.carrier() == CarrierTCP })
	if m2.reconnects.Load() != 0 {
		t.Fatalf("the return counted %d reconnects", m2.reconnects.Load())
	}
	// No throttle controller and no upgrade on TCP.
	drivePath(t, m2, byKind(uploadLoss(10_000), clean(10_000)))
	time.Sleep(time.Second)
	if m2.carrier() != CarrierTCP || d2.count(CarrierHTTPS3) != 1 {
		t.Fatalf("carrier %v, QUIC dialed %d times", m2.carrier(), d2.count(CarrierHTTPS3))
	}
}

// 优先 TCP with a relay that does not offer TCP behaves as 自动: QUIC first,
// and the supervisor does not try TCP.
func TestCarrierPreferTCPUnsupported(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	m.setCarriers([]Carrier{CarrierTCP, CarrierHTTPS3})
	m.caches.memory.setTCPUnsupported(time.Now(), true)
	runSupervisor(t, m)
	if m.carrier() != CarrierHTTPS3 {
		t.Fatalf("started on %v", m.carrier())
	}
	time.Sleep(time.Second)
	if n := d.count(CarrierTCP); n != 0 {
		t.Fatalf("TCP dialed %d times while unsupported", n)
	}
}

// 仅 HTTPS/3: a suspicion never dials TCP; the controller moves QUIC to a new
// source port at most once per verdictBase.
func TestCarrierThrottleQUICOnly(t *testing.T) {
	health := throttleHealth()
	health.switchDwell = 300 * time.Millisecond
	health.verdictBase = 1500 * time.Millisecond
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, health)
	m.allowed[CarrierTCP] = false
	m.setCarriers([]Carrier{CarrierHTTPS3})
	runSupervisor(t, m)
	drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
	waitFor(t, 15*time.Second, "two migrations", func() bool { return m.migrations.Load() >= 2 })
	time.Sleep(time.Second)
	migrated := quicCarriers(d)[0].migrations()
	for i := 1; i < len(migrated); i++ {
		if gap := migrated[i].Sub(migrated[i-1]); gap < health.verdictBase {
			t.Fatalf("migrations %v apart", gap)
		}
	}
	if n := d.count(CarrierTCP); n != 0 || m.carrier() != CarrierHTTPS3 {
		t.Fatalf("TCP dialed %d times; carrier %v", n, m.carrier())
	}
}

func TestThrottleAssess(t *testing.T) {
	base := carrierStats{packetsSent: 1000, packetsLost: 10, packetsReceived: 2000, packetsMissing: 5, bytesSent: 1 << 20, bytesReceived: 1 << 21}
	after := func(sent, lost, received, missing uint64, srtt, minRTT time.Duration) carrierStats {
		s := base
		s.packetsSent += sent
		s.packetsLost += lost
		s.packetsReceived += received
		s.packetsMissing += missing
		s.bytesSent += 500_000
		s.bytesReceived += 1_500_000
		s.srtt, s.minRTT = srtt, minRTT
		return s
	}
	ms := time.Millisecond
	for _, test := range []struct {
		name    string
		kind    Carrier
		after   carrierStats
		suspect bool
		// loss: suspect for its loss, not only for its RTT.
		loss bool
	}{
		{"clean", CarrierHTTPS3, after(1000, 5, 1000, 5, 40*ms, 40*ms), false, false},
		{"upload loss 2 %", CarrierHTTPS3, after(1000, 20, 0, 0, 40*ms, 40*ms), true, true},
		{"upload loss 1.9 %", CarrierHTTPS3, after(1000, 19, 0, 0, 40*ms, 40*ms), false, false},
		{"upload loss, 299 packets", CarrierHTTPS3, after(299, 299, 0, 0, 40*ms, 40*ms), false, false},
		{"download loss 2 %", CarrierHTTPS3, after(0, 0, 980, 20, 40*ms, 40*ms), true, true},
		{"download loss 1.9 %", CarrierHTTPS3, after(0, 0, 981, 19, 40*ms, 40*ms), false, false},
		{"download loss, 299 packets", CarrierHTTPS3, after(0, 0, 299, 299, 40*ms, 40*ms), false, false},
		{"shaped, 2·MinRTT", CarrierHTTPS3, after(150, 0, 150, 0, 400*ms, 200*ms), true, false},
		{"shaped, MinRTT + 100 ms", CarrierHTTPS3, after(150, 0, 150, 0, 120*ms, 20*ms), true, false},
		{"shaped, just under", CarrierHTTPS3, after(150, 0, 150, 0, 119*ms, 20*ms), false, false},
		{"shaped, 299 packets", CarrierHTTPS3, after(150, 0, 149, 0, 400*ms, 20*ms), false, false},
		{"shaped, MinRTT unknown", CarrierHTTPS3, after(1000, 0, 1000, 0, 400*ms, 0), false, false},
		{"shaped and upload loss", CarrierHTTPS3, after(1000, 20, 0, 0, 400*ms, 20*ms), true, true},
		{"TCP is never suspect", CarrierTCP, after(1000, 500, 1000, 500, 400*ms, 20*ms), false, false},
		{"lost count went back", CarrierHTTPS3, after(1000, 0, 1000, 0, 40*ms, 40*ms), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			stats := test.after
			if test.name == "lost count went back" {
				stats.packetsLost = 0
			}
			a := defaultHealth.assess(test.kind, base, stats, 2*time.Second)
			if a.suspect != test.suspect || a.loss != test.loss {
				t.Fatalf("suspect %v, loss %v", a.suspect, a.loss)
			}
			if a.rate != 1_000_000 {
				t.Fatalf("rate %v B/s, want 1e6", a.rate)
			}
		})
	}
	var state throttleState
	for _, w := range []assessment{{suspect: true, rate: 100}, {rate: 1000}, {suspect: true, rate: 300}} {
		copy(state.windows[1:], state.windows[:assessWindows-1])
		state.windows[0] = w
		state.count = min(state.count+1, assessWindows)
		if state.count == 1 && state.suspicion() {
			t.Fatal("one suspect window is a suspicion")
		}
	}
	if !state.suspicion() || state.suspectRate() != 200 || state.lossy() {
		t.Fatalf("suspicion %v, rate %v, lossy %v", state.suspicion(), state.suspectRate(), state.lossy())
	}
	state.windows[2].loss = true
	if !state.lossy() {
		t.Fatal("a window suspect for its loss does not make the suspicion lossy")
	}
	state.windows[0].suspect = false
	if state.suspicion() {
		t.Fatal("one of three suspect windows is a suspicion")
	}
}

func TestCarrierMemoryVerdicts(t *testing.T) {
	var memory carrierMemory
	const base, limit = 5 * time.Minute, 2 * time.Hour
	now := time.Now()
	if kind, count := memory.lastVerdict("a"); kind != verdictNone || count != 0 || memory.impaired("a") {
		t.Fatalf("empty memory: %v×%d", kind, count)
	}
	// Consecutive verdicts of one kind double their life up to the cap.
	for i, want := range []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute,
		80 * time.Minute, 2 * time.Hour, 2 * time.Hour} {
		if life := memory.recordVerdict("a", verdictTCPBetter, now, base, limit); life != want {
			t.Fatalf("verdict %d lives %v, want %v", i+1, life, want)
		}
	}
	if kind, count := memory.lastVerdict("a"); kind != verdictTCPBetter || count != 7 {
		t.Fatalf("verdict %v×%d", kind, count)
	}
	if !memory.impaired("a") || memory.impaired("b") {
		t.Fatal("a TCP better verdict marks only its network impaired")
	}
	if memory.activeVerdict("a", now.Add(2*time.Hour-time.Second)) != verdictTCPBetter ||
		memory.activeVerdict("a", now.Add(2*time.Hour)) != verdictNone {
		t.Fatal("the verdict does not expire after two hours")
	}
	if until := memory.tcpBetterUntil("a"); !until.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("expires at %v", until)
	}
	// A verdict of the other kind starts over.
	if life := memory.recordVerdict("a", verdictTCPNoBetter, now, base, limit); life != base {
		t.Fatalf("first TCP no better verdict lives %v", life)
	}
	if memory.impaired("a") || !memory.tcpBetterUntil("a").IsZero() {
		t.Fatal("a TCP no better verdict marks the network impaired")
	}
	// An expired verdict still counts toward the next.
	if life := memory.recordVerdict("a", verdictTCPNoBetter, now.Add(time.Hour), base, limit); life != 10*time.Minute {
		t.Fatalf("second TCP no better verdict lives %v", life)
	}
	// One A/B per network per base.
	if !memory.startTrial("a", now, base) || memory.startTrial("a", now.Add(base-time.Second), base) ||
		!memory.startTrial("b", now, base) || !memory.startTrial("a", now.Add(base), base) {
		t.Fatal("A/B limit")
	}
	// A healthy period clears the verdicts, not the A/B limit.
	memory.clearVerdicts("a")
	if kind, count := memory.lastVerdict("a"); kind != verdictNone || count != 0 {
		t.Fatalf("after the reset: %v×%d", kind, count)
	}
	if memory.startTrial("a", now.Add(base+time.Second), base) {
		t.Fatal("the reset lifted the A/B limit")
	}
	if life := memory.recordVerdict("a", verdictTCPBetter, now, base, limit); life != base {
		t.Fatalf("first verdict after the reset lives %v", life)
	}
	// The memory is bounded.
	for i := range 3 * maxNetworkVerdicts {
		memory.recordVerdict(string(rune('A'+i)), verdictTCPBetter, now.Add(time.Duration(i)), base, limit)
	}
	if n := len(memory.verdicts); n != maxNetworkVerdicts {
		t.Fatalf("%d networks remembered", n)
	}
	if kind, _ := memory.lastVerdict(string(rune('A' + 3*maxNetworkVerdicts - 1))); kind != verdictTCPBetter {
		t.Fatal("the newest network was forgotten")
	}
}

// trialAtOf returns when the latest TCP A/B on network started.
func trialAtOf(m *carrierManager, network string) time.Time {
	m.caches.memory.mu.Lock()
	defer m.caches.memory.mu.Unlock()
	if v := m.caches.memory.verdicts[network]; v != nil {
		return v.trialAt
	}
	return time.Time{}
}

// A standing queue on a path that is not throttled (bufferbloat on LTE or
// DSL): SRTT three times MinRTT at a flat rate, without loss, so every window
// is shaped. The controller never moves QUIC to a new source port: in 自动 it
// runs one TCP A/B, which finds TCP no better, and in 仅 HTTPS/3 it does
// nothing.
func TestCarrierThrottleBloat(t *testing.T) {
	bloat := clean(10_000)
	bloat.srtt, bloat.minRTT = 300*time.Millisecond, 100*time.Millisecond
	noMigrations := func(t *testing.T, d *failoverDialers, m *carrierManager) {
		t.Helper()
		for i, quic := range quicCarriers(d) {
			if n := len(quic.migrations()); n != 0 {
				t.Fatalf("QUIC carrier %d: %d migrate calls", i, n)
			}
		}
		if n := m.migrations.Load(); n != 0 {
			t.Fatalf("%d migrations", n)
		}
	}
	t.Run("自动", func(t *testing.T) {
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		m := failoverManager(t, d, throttleHealth())
		runSupervisor(t, m)
		drivePath(t, m, byKind(bloat, clean(10_000)))
		waitFor(t, 15*time.Second, "a TCP no better verdict", func() bool {
			kind, _ := verdictOf(m)
			return kind == verdictTCPNoBetter
		})
		waitFor(t, 5*time.Second, "the return to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
		time.Sleep(3 * time.Second) // 30 more windows, 7 dwells of suspicion
		noMigrations(t, d, m)
		if n := d.count(CarrierTCP); n != 1 {
			t.Fatalf("TCP dialed %d times, want one A/B", n)
		}
		if kind, count := verdictOf(m); kind != verdictTCPNoBetter || count != 1 || m.carrier() != CarrierHTTPS3 {
			t.Fatalf("verdict %v×%d, carrier %v", kind, count, m.carrier())
		}
	})
	t.Run("仅 HTTPS/3", func(t *testing.T) {
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		m := failoverManager(t, d, throttleHealth())
		m.allowed[CarrierTCP] = false
		m.setCarriers([]Carrier{CarrierHTTPS3})
		runSupervisor(t, m)
		drivePath(t, m, byKind(bloat, clean(10_000)))
		time.Sleep(3 * time.Second)
		noMigrations(t, d, m)
		if n, quic := d.count(CarrierTCP), len(quicCarriers(d)); n != 0 || quic != 1 || m.carrier() != CarrierHTTPS3 {
			t.Fatalf("TCP dialed %d times, %d QUIC carriers, carrier %v", n, quic, m.carrier())
		}
		if kind, _ := verdictOf(m); kind != verdictNone {
			t.Fatalf("verdict %v", kind)
		}
	})
}

// A TCP A/B that carries fewer than assessMinPackets packets measured the
// demand of the apps, not TCP's capacity: it records no verdict either way,
// and the tunnel returns to QUIC. Its A/B limit still holds.
func TestCarrierThrottleTrialDemandFloor(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	// TCP moves three times QUIC's bytes in few packets: one envelope per
	// 5 ms tick, about 60 in the 300 ms trial.
	drivePath(t, m, byKind(uploadLoss(10_000), pathTick{bytes: 30_000}))
	waitFor(t, 15*time.Second, "the TCP A/B", func() bool { return d.count(CarrierTCP) == 1 })
	waitFor(t, 5*time.Second, "the return to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
	time.Sleep(time.Second) // more dwells of suspicion
	if kind, count := verdictOf(m); kind != verdictNone || count != 0 {
		t.Fatalf("an app-limited A/B recorded %v×%d", kind, count)
	}
	if n := d.count(CarrierTCP); n != 1 || m.carrier() != CarrierHTTPS3 || m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatalf("TCP dialed %d times, carrier %v, impaired %v", n, m.carrier(), m.caches.memory.impaired(netpath.Hint{}.Key()))
	}
}

// A TCP better verdict in force is honoured when the tunnel is on QUIC: after
// a migration back to its network, and on a suspicion there. TCP comes back
// without a new source port or a second A/B, and nothing new is recorded.
func TestCarrierThrottleVerdictInForce(t *testing.T) {
	t.Run("home, away, home", func(t *testing.T) {
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		m := failoverManager(t, d, throttleHealth())
		runSupervisor(t, m)
		home := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4, Network: "home"}
		cell := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv4}
		if !m.networkChanged(home) {
			t.Fatal("NetworkChanged refused home")
		}
		drivePath(t, m, func(c *failoverCarrier) pathTick {
			if c.kind() == CarrierTCP {
				return clean(30_000)
			}
			if m.currentHint().Network == "home" {
				return uploadLoss(10_000)
			}
			return clean(10_000)
		})
		waitFor(t, 15*time.Second, "TCP better at home", func() bool {
			kind, _ := m.caches.memory.lastVerdict(home.Key())
			return kind == verdictTCPBetter && m.carrier() == CarrierTCP
		})
		trialAt := trialAtOf(m, home.Key())
		// TCP cannot migrate: the race on cellular starts with QUIC.
		m.networkChanged(cell)
		waitFor(t, 5*time.Second, "QUIC on cellular", func() bool { return m.carrier() == CarrierHTTPS3 })
		away := quicCarriers(d)
		quic := away[len(away)-1]
		tcpDials := d.count(CarrierTCP)
		time.Sleep(100 * time.Millisecond)
		m.networkChanged(home)
		waitFor(t, m.health.switchDwell, "TCP at home within a dwell", func() bool { return m.carrier() == CarrierTCP })
		time.Sleep(time.Second) // more than two dwells on TCP
		if n := len(quic.migrations()); n != 0 {
			t.Fatalf("the QUIC carrier migrated %d times", n)
		}
		if n := d.count(CarrierTCP); n != tcpDials+1 || !trialAtOf(m, home.Key()).Equal(trialAt) {
			t.Fatalf("TCP dialed %d times after %d; A/B at %v, then %v", n, tcpDials, trialAt, trialAtOf(m, home.Key()))
		}
		if kind, count := m.caches.memory.lastVerdict(home.Key()); kind != verdictTCPBetter || count != 1 || m.carrier() != CarrierTCP {
			t.Fatalf("home verdict %v×%d, carrier %v", kind, count, m.carrier())
		}
	})
	t.Run("suspicion", func(t *testing.T) {
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		m := failoverManager(t, d, throttleHealth())
		runSupervisor(t, m)
		network := netpath.Hint{}.Key()
		m.caches.memory.recordVerdict(network, verdictTCPBetter, time.Now(), time.Hour, time.Hour)
		drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
		waitFor(t, 15*time.Second, "the move to TCP", func() bool { return m.carrier() == CarrierTCP })
		if n := len(quicCarriers(d)[0].migrations()); n != 0 {
			t.Fatalf("%d migrate calls before the move to TCP", n)
		}
		if at := trialAtOf(m, network); !at.IsZero() || d.count(CarrierTCP) != 1 {
			t.Fatalf("A/B at %v; TCP dialed %d times", at, d.count(CarrierTCP))
		}
		if kind, count := verdictOf(m); kind != verdictTCPBetter || count != 1 {
			t.Fatalf("verdict %v×%d", kind, count)
		}
	})
}

// 优先 TCP on QUIC after a network change: the upgrade backoff that TCP's
// failures grew on the old network starts over, TCP is tried on the new
// network at once, and a failure there backs off from upgradeAfter.
func TestCarrierPreferTCPNetworkChange(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	d.set(CarrierTCP, failoverBehavior{fail: true})
	health := failoverHealth()
	health.upgradeAfter = 300 * time.Millisecond
	m := failoverManager(t, d, health)
	m.allowed = [4]bool{}
	m.setCarriers([]Carrier{CarrierTCP, CarrierHTTPS3})
	runSupervisor(t, m)
	if m.carrier() != CarrierHTTPS3 {
		t.Fatalf("started on %v", m.carrier())
	}
	a := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv4}
	b := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4, Network: "b"}
	c := netpath.Hint{Available: true, Name: "en0", Index: 5, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4, Network: "c"}
	m.networkChanged(a)
	time.Sleep(5 * time.Second) // TCP fails again and again; the backoff passes 2 s
	// TCP still fails on b: it is tried at once, then after about upgradeAfter.
	tries := d.count(CarrierTCP)
	m.networkChanged(b)
	waitFor(t, health.upgradeAfter, "a TCP try on network b", func() bool { return d.count(CarrierTCP) > tries })
	waitFor(t, 3*health.upgradeAfter, "the next TCP try", func() bool { return d.count(CarrierTCP) > tries+1 })
	times := d.times(CarrierTCP)
	if gap := times[tries+1].Sub(times[tries]); gap > 2*health.upgradeAfter {
		t.Fatalf("the second TCP try on network b came %v after the first", gap)
	}
	// TCP works on c: the tunnel is back on TCP within upgradeAfter.
	d.set(CarrierTCP, failoverBehavior{})
	m.networkChanged(c)
	waitFor(t, health.upgradeAfter, "TCP on network c", func() bool { return m.carrier() == CarrierTCP })
	if n := len(quicCarriers(d)); n != 1 || m.reconnects.Load() != 0 {
		t.Fatalf("%d QUIC carriers, %d reconnects", n, m.reconnects.Load())
	}
}

// The probation after a return to QUIC belongs to the network it began on.
// A move to another network ends it without the healthy reset, so that
// network's verdicts stay, and so do those of the first network, also after
// a quick trip away and back (handleNetwork ends the probation). A move that
// does not reach handleNetwork (another network on the same interface) keeps
// the probation, and healthy() then leaves both networks' verdicts alone.
func TestCarrierThrottleProbationNetwork(t *testing.T) {
	health := throttleHealth()
	health.verdictBase = time.Second
	health.healthyAfter = 2 * time.Second
	home := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4, Network: "home"}
	office := netpath.Hint{Available: true, Name: "en0", Index: 5, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4, Network: "office"}
	// officeSameInterface is the office reached on home's interface index:
	// NetworkChanged updates the hint without a carrier move.
	officeSameInterface := office
	officeSameInterface.Index = home.Index
	// probationAtHome returns a manager on QUIC at home in the probation
	// that followed a TCP better verdict there (×1, expired), with the
	// office measured long ago: TCP better three times, expired.
	probationAtHome := func(t *testing.T) *carrierManager {
		d := newFailoverDialers(t)
		d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
		m := failoverManager(t, d, health)
		runSupervisor(t, m)
		if !m.networkChanged(home) {
			t.Fatal("NetworkChanged refused home")
		}
		var throttled atomic.Bool
		throttled.Store(true)
		drivePath(t, m, func(c *failoverCarrier) pathTick {
			if c.kind() == CarrierTCP {
				return clean(30_000)
			}
			if throttled.Load() && m.currentHint().Network == "home" {
				return uploadLoss(10_000)
			}
			return clean(10_000)
		})
		waitFor(t, 15*time.Second, "TCP better at home", func() bool {
			kind, _ := m.caches.memory.lastVerdict(home.Key())
			return kind == verdictTCPBetter && m.carrier() == CarrierTCP
		})
		throttled.Store(false)
		long := time.Now().Add(-24 * time.Hour)
		for range 3 {
			m.caches.memory.recordVerdict(office.Key(), verdictTCPBetter, long, time.Minute, time.Hour)
		}
		waitFor(t, 10*time.Second, "the upgrade to QUIC at home", func() bool { return m.carrier() == CarrierHTTPS3 })
		return m
	}
	verdictsKept := func(t *testing.T, m *carrierManager) {
		t.Helper()
		if kind, count := m.caches.memory.lastVerdict(office.Key()); kind != verdictTCPBetter || count != 3 {
			t.Fatalf("office verdict %v×%d after home's probation", kind, count)
		}
		if kind, count := m.caches.memory.lastVerdict(home.Key()); kind != verdictTCPBetter || count != 1 {
			t.Fatalf("home verdict %v×%d: the probation ended with the healthy reset", kind, count)
		}
		if m.carrier() != CarrierHTTPS3 {
			t.Fatalf("carrier %v", m.carrier())
		}
	}
	t.Run("another network", func(t *testing.T) {
		m := probationAtHome(t)
		m.networkChanged(office)
		time.Sleep(health.healthyAfter + time.Second)
		verdictsKept(t, m)
	})
	t.Run("away and back", func(t *testing.T) {
		// The trip to the office ended home's probation: back home within
		// healthyAfter, the QUIC time spent partly at the office does not
		// reset home.
		m := probationAtHome(t)
		m.networkChanged(office)
		time.Sleep(300 * time.Millisecond)
		m.networkChanged(home)
		time.Sleep(health.healthyAfter + time.Second)
		verdictsKept(t, m)
	})
	t.Run("same interface", func(t *testing.T) {
		m := probationAtHome(t)
		if !m.networkChanged(officeSameInterface) || m.currentHint().Key() != office.Key() {
			t.Fatal("NetworkChanged did not take the office")
		}
		time.Sleep(health.healthyAfter + time.Second)
		verdictsKept(t, m)
	})
}
