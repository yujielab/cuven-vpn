package romecc

import (
	"testing"
	"time"
)

// TestSimCleanBulk is the clean-path bulk cell: 20 Mbit/s, 80 ms, a 1 BDP FIFO, no random loss, the lab's window
// (5 s of warm-up, then 20 s). The goodput session measured the stack's ceiling there at 19.23 Mbit/s of
// application bytes; the share of the line here scales to it. HY2-bbr is bbr1, whose PROBE_RTT (four packets for
// 200 ms every 10 s) costs about 3 %, as measured (18.6 of 19.23). cc-rttconfirm skips PROBE_RTT while the path is
// seen queue-free anyway; cc-drain empties the queue PROBE_BW's probe built. SIMULATED, 3 seeds.
func TestSimCleanBulk(t *testing.T) {
	longSim(t)
	const ceiling = 19.23 // Mbit/s, the goodput session's measured ceiling
	rows := []simRow{
		{name: "bbr1 (HY2-bbr)", sender: BBR1},
		{name: "bbrq", sender: BBRQ},
		{name: "bbrq+confirm", sender: BBRQ, exp: "cc-rttconfirm"},
		{name: "bbrq+confirm+drain", sender: BBRQ, exp: "cc-rttconfirm,cc-drain"},
		{name: "proposed (lt+c+d+pol)", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-police"},
		{name: "brutal (HY2-brutal)", brutal: simRate},
	}
	const (
		dur   = 25 * time.Second
		seeds = 3
	)
	share := map[string]float64{}
	for _, burst := range []time.Duration{0, 5 * time.Millisecond} {
		path := simPath{rate: simRate, owd: simOWD, buffer: simBDP, ackBurst: burst}
		for _, r := range rows {
			var g, lost, startLost float64
			for seed := range seeds {
				f := &simFlow{name: r.name, ctrl: r.make()}
				s := runSim(path, []*simFlow{f}, 5*time.Second, uint64(seed)+201)
				startLost += float64(f.lostPkts) / seeds
				_ = s
				f = &simFlow{name: r.name, ctrl: r.make()}
				runSim(path, []*simFlow{f}, dur, uint64(seed)+201)
				g += f.goodput(5*time.Second, dur, simRate) / seeds
				lost += float64(f.lostPkts) / seeds
			}
			if burst == 0 {
				share[r.name] = g
			}
			t.Logf("ack burst %d ms  %-22s goodput s5-25 %.4f of the line = %5.2f Mbit/s of the %.2f ceiling  lost %4.0f packets per 25 s (%3.0f in the first 5 s)",
				burst/time.Millisecond, r.name, g, g*ceiling, ceiling, lost, startLost)
		}
	}
	if p, h := share["proposed (lt+c+d+pol)"], share["bbr1 (HY2-bbr)"]; p < 0.998 || p < h*1.02 {
		t.Errorf("clean path: the proposed set %.4f, HY2-bbr %.4f: want the ceiling and 2 %% above HY2-bbr", p, h)
	}
}
