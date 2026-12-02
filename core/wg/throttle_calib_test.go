package wg

import (
	"encoding/json"
	"os"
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
