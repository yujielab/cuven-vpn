package romecc

import (
	"fmt"
	"testing"
	"time"
)

// TestSimWorkingLatency is the simulated counterpart of the lab's RPM cell: one bulk download on the clean 20 Mbit/s
// 80 ms line with a deep FIFO (1 s), with and without ACK aggregation on the return path. RPM here is 60000 over
// the base RTT plus the FIFO's median delay, the delay a probe beside the bulk flow waits behind. SIMULATED.
//
// Without aggregation no BBRv1 keeps a standing queue in this model. With it (5 to 20 ms, as Wi-Fi, cellular and
// batched receive paths have) BBRv1 sits at its window, 84 to 98 ms of queue whatever the PROBE_RTT; cc-drain
// (PROBE_BW's drain down to the BDP) removes half or more of it at no goodput cost, and is the switch proposed for
// the downlink's working latency. cc-qcap alone must never cost goodput: before its Futile rule it cut 20 ms of
// aggregation down to 3 % of the line.
func TestSimWorkingLatency(t *testing.T) {
	longSim(t)
	rows := []simRow{
		{name: "bbr1 (HY2-bbr)", sender: BBR1},
		{name: "bbrq", sender: BBRQ},
		{name: "bbrq+confirm", sender: BBRQ, exp: "cc-rttconfirm"},
		{name: "bbrq+drain", sender: BBRQ, exp: "cc-drain"},
		{name: "bbrq+qcap", sender: BBRQ, exp: "cc-qcap"},
		{name: "bbrq+confirm+qcap", sender: BBRQ, exp: "cc-rttconfirm,cc-qcap"},
		{name: "bbrq+confirm+drain", sender: BBRQ, exp: "cc-rttconfirm,cc-drain"},
		{name: "bbrq+drain+qcap", sender: BBRQ, exp: "cc-drain,cc-qcap"},
		{name: "losstol+confirm+drain", sender: LossTol, exp: "cc-rttconfirm,cc-drain"},
		{name: "lt+conf+drain+p64+pt", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-ptest"},
		{name: "lt+conf+drain+p64+pt+qcap", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-ptest,cc-qcap"},
		{name: "losstol", sender: LossTol},
		{name: "losstol+confirm+qcap", sender: LossTol, exp: "cc-rttconfirm,cc-qcap"},
		{name: "brutal", brutal: simRate},
	}
	const dur = 30 * time.Second
	got := map[string]simCell{}
	for _, burst := range []time.Duration{0, 5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond} {
		path := simPath{rate: simRate, owd: simOWD, buffer: int(simRate), ackBurst: burst}
		for _, r := range rows {
			c := simCellOf(r, path, simRate, dur, 2)
			got[fmt.Sprintf("%d/%s", burst/time.Millisecond, r.name)] = c
			if r.brutal == 0 && c.late < 0.96 { // bbr1: PROBE_RTT costs it 3 %
				t.Errorf("ack burst %v: %s goodput %v", burst, r.name, c)
			}
			t.Logf("ack burst %2d ms  %-22s %v  RPM %.0f", burst/time.Millisecond, r.name, c, c.rpm(2*simOWD))
		}
	}
	for _, burst := range []int{5, 10, 20} {
		base := got[fmt.Sprintf("%d/bbr1 (HY2-bbr)", burst)]
		for _, row := range []string{"bbrq+confirm+drain", "lt+conf+drain+p64+pt"} {
			if c := got[fmt.Sprintf("%d/%s", burst, row)]; c.rpm(2*simOWD) < 1.3*base.rpm(2*simOWD) || c.late < base.late {
				t.Errorf("ack burst %d ms: %s RPM %.0f goodput %.4f against bbr1's %.0f %.4f", burst, row,
					c.rpm(2*simOWD), c.late, base.rpm(2*simOWD), base.late)
			}
		}
	}
}
