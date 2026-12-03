package wg

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// TestPerfThrottleWindows is the Sim calibration probe (N3, DESIGN12 F8): a bulk download through the real tunnel
// (wireguard-go, gVisor TCP, the HTTPS/3 carrier, the relay) behind the throttle lab's cells, 仅 HTTPS/3, sampling the
// carrier's counters every 10 s exactly as the throttle controller's windows read them. The windows go to the file
// CUVEN_PERF_WINDOWS as pathclass records, for comparison with the same cells in core/internal/sim and for
// cmd/cuven-throttle-train. 仅 HTTPS/3 runs no TCP A/B, but the controller may still move QUIC to a new source port.
func TestPerfThrottleWindows(t *testing.T) {
	perfRequire(t)
	out := os.Getenv("CUVEN_PERF_WINDOWS")
	if out == "" {
		t.Skip("set CUVEN_PERF_WINDOWS to a file for the windows")
	}
	measure := perfSeconds(90 * time.Second)
	const rtt = 40 * time.Millisecond
	open := perfImpair{delay: rtt / 2}
	cells := []struct {
		name     string
		class    pathclass.Class
		up, down perfImpair
	}{
		{"clean", pathclass.Clean, open, open},
		{"udp-policed-2mbit", pathclass.Policed, perfImpair{delay: rtt / 2, rate: 2_000_000, burst: 8 << 10}, perfImpair{delay: rtt / 2, rate: 2_000_000, burst: 8 << 10}},
		{"policed-10mbit-64k", pathclass.Policed, open, perfImpair{delay: rtt / 2, rate: 10_000_000, burst: 64 << 10}},
		{"bloat", pathclass.Queue, perfImpair{delay: rtt / 2, rate: 10_000_000, queue: time.Second}, perfImpair{delay: rtt / 2, rate: 10_000_000, queue: time.Second}},
		{"lossy-1pct", pathclass.Lossy, open, perfImpair{delay: rtt / 2, loss: 0.01}},
		{"lossy-3pct", pathclass.Lossy, open, perfImpair{delay: rtt / 2, loss: 0.03}},
		// Residual random loss of an ordinary Wi-Fi or LTE line: not throttling, never to be acted on.
		{"clean-loss-0.3pct", pathclass.Clean, open, perfImpair{delay: rtt / 2, loss: 0.003}},
		{"policed-1mbit-8k", pathclass.Policed, open, perfImpair{delay: rtt / 2, rate: 1_000_000, burst: 8 << 10}},
		{"policed-5mbit-32k", pathclass.Policed, open, perfImpair{delay: rtt / 2, rate: 5_000_000, burst: 32 << 10}},
	}
	if list := os.Getenv("CUVEN_PERF_CELLS"); list != "" {
		cells = slices.DeleteFunc(cells, func(c struct {
			name     string
			class    pathclass.Class
			up, down perfImpair
		}) bool {
			return !slices.Contains(strings.Split(list, ","), c.name)
		})
	}
	file, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	var mu sync.Mutex
	for _, cell := range cells {
		path := perfPath{carrier: CarrierHTTPS3, impaired: true, up: cell.up, down: cell.down}
		perfRunTunnel(t, cell.name, path, func(t *testing.T, env *perfEnv) {
			link := perfConnect(t, env)
			stop := make(chan struct{})
			var sampler sync.WaitGroup
			sampler.Go(func() {
				var before carrierStats
				if ac := env.client.mgr.current.Load(); ac != nil {
					before = ac.conn.stats()
				}
				tick := time.NewTicker(10 * time.Second)
				defer tick.Stop()
				for {
					select {
					case <-stop:
						return
					case <-tick.C:
					}
					ac := env.client.mgr.current.Load()
					if ac == nil {
						continue
					}
					after := ac.conn.stats()
					w := pathclass.Window{
						Elapsed: 10 * time.Second,
						Sent:    delta(after.packetsSent, before.packetsSent), Lost: delta(after.packetsLost, before.packetsLost),
						Received: delta(after.packetsReceived, before.packetsReceived), Missing: delta(after.packetsMissing, before.packetsMissing),
						Bytes: delta(after.bytesSent, before.bytesSent) + delta(after.bytesReceived, before.bytesReceived),
						SRTT:  after.srtt, MinRTT: after.minRTT,
					}
					before = after
					mu.Lock()
					_ = encoder.Encode(pathclass.RecordOf("realtime", pathclass.Labelled{Cell: cell.name, Class: cell.class, Window: w}))
					mu.Unlock()
				}
			})
			perfRunBulk(t, link, perfBulk{warm: time.Second, measure: measure})
			close(stop)
			sampler.Wait()
		})
	}
}

// TestPerfThrottleTR1 is TR1's end-to-end gate (DESIGN12 U3 oracle, on the real-time harness): the real tunnel in 自动
// with the throttle parameters set to TR1 (as a throttle module v2 would set them) behind the policer R1 never acts
// on, policed-10mbit-64k on UDP with TCP open at 50 Mbit/s, must reach TCP within 150 s; behind the bloated line
// (20 Mbit/s with a 250 ms queue on both carriers) it must not move QUIC to a new source port. CUVEN_PERF_SECONDS
// sets the length (default 240 s).
func TestPerfThrottleTR1(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(240 * time.Second)
	const rtt = 40 * time.Millisecond
	tcp := perfImpair{delay: rtt / 2, rate: 50_000_000}
	open := perfImpair{delay: rtt / 2}
	policed := perfImpair{delay: rtt / 2, rate: 10_000_000, burst: 64 << 10}
	bloat := perfImpair{delay: rtt / 2, rate: 20_000_000, queue: 250 * time.Millisecond}
	bloatTCP := perfImpair{delay: rtt / 2, rate: 20_000_000}
	auto := []Carrier{CarrierHTTPS3, CarrierTCP}
	// CUVEN_PERF_RULE=r1 runs the same cells with the built-in rule, for the baseline.
	baseline := os.Getenv("CUVEN_PERF_RULE") == "r1"
	if !baseline {
		p := DefaultThrottleParams()
		p.SuspectLoss, p.MinLost = pathclass.TR1.SuspectLoss, pathclass.TR1.MinLost
		UseThrottle(&p)
		t.Cleanup(func() { UseThrottle(nil) })
	}
	cells := []struct {
		name string
		path perfPath
	}{
		{"policed-10mbit-64k", perfPath{carrier: CarrierHTTPS3, carriers: auto, impaired: true, up: open, down: policed, tcpUp: &tcp, tcpDown: &tcp}},
		{"bloat-20mbit-250ms", perfPath{carrier: CarrierHTTPS3, carriers: auto, impaired: true, up: bloat, down: bloat, tcpUp: &bloatTCP, tcpDown: &bloatTCP}},
	}
	for _, cell := range cells {
		perfRunTunnel(t, cell.name, cell.path, func(t *testing.T, env *perfEnv) {
			link := perfConnect(t, env)
			started := time.Now()
			var tcpAt time.Duration
			stop := make(chan struct{})
			var sampler sync.WaitGroup
			sampler.Go(func() {
				tick := time.NewTicker(100 * time.Millisecond)
				defer tick.Stop()
				for {
					select {
					case <-stop:
						return
					case <-tick.C:
					}
					if tcpAt == 0 && env.client.Carrier() == CarrierTCP.String() {
						tcpAt = time.Since(started)
					}
				}
			})
			perfRunBulk(t, link, perfBulk{warm: time.Second, measure: measure})
			close(stop)
			sampler.Wait()
			migrations := env.client.Counters().PathMigrations
			t.Logf("%s: first move to TCP at %v (0: never), %d new source ports", cell.name, tcpAt.Round(time.Second), migrations)
			switch {
			case baseline:
			case cell.name == "policed-10mbit-64k":
				if tcpAt == 0 || tcpAt > 150*time.Second {
					t.Errorf("TR1 did not reach TCP within 150 s behind the 10 Mbit/s policer (%v)", tcpAt)
				}
			default:
				if migrations != 0 {
					t.Errorf("TR1 moved QUIC to a new source port %d times on a bloated line", migrations)
				}
			}
		})
	}
}
