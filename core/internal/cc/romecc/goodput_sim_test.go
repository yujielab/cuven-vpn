package romecc

import (
	"testing"
	"time"
)

// TestSimGoodputLimit holds the loss-tolerant senders against the limit of their goodput under random loss p, and
// against Brutal (Hysteria 2) in the same model. Goodput is the bytes delivered per second, seconds 10 to 30, 3
// seeds; every sender carries the same QUIC overhead, so the ratios hold for application bytes as well.
//
//   - Loss before the bottleneck (the matrix's model): what survives the loss is all the line carries, so the
//     limit is the line itself, 20 Mbit/s.
//   - Loss after the bottleneck (a lossy last hop): lost packets have used the line, so the limit is (1−p) of it.
//     A sender pacing at the line's rate reaches it with no queue; Brutal sends the line's rate over (1−p), so the
//     FIFO overflows and its overshoot is dropped on top of the random loss. Those drops cost Brutal line bytes
//     (wire 1.38 at 10 %) and a full FIFO (79 ms), not goodput: the line is busy either way, so Brutal reaches the
//     limit as well and no sender can be 1 % above it. The proposed set (lt+conf+drain+police) ties it within
//     0.1 % with a sixth of its queue.
//
// SIMULATED: the model leaves out the stream layer, so a retransmission costs only its line time.
func TestSimGoodputLimit(t *testing.T) {
	longSim(t)
	rows := []simRow{
		{name: "bbr1 (HY2-bbr)", sender: BBR1},
		{name: "bbrq", sender: BBRQ},
		{name: "losstol", sender: LossTol},
		{name: "lt+conf+drain+p64+pt", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-ptest"},
		{name: "lt+conf+drain+police", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-police"},
		{name: "lt+conf+drain+p64+pol", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-probe=64,cc-lt-police"},
		{name: "brutal (HY2-brutal)", brutal: simRate},
	}
	const dur = 30 * time.Second
	for _, after := range []bool{false, true} {
		for _, loss := range []float64{0.01, 0.03, 0.10} {
			path := simPath{rate: simRate, owd: simOWD, buffer: simBDP, loss: loss, lossAfter: after}
			limit := 1.0
			where := "before"
			if after {
				limit, where = 1-loss, "after "
			}
			got := map[string]simCell{}
			for _, r := range rows {
				c := simCellOf(r, path, simRate, dur, 3)
				got[r.name] = c
				t.Logf("loss %2.0f%% %s  %-22s goodput %5.2f Mbit/s = %.4f of the limit  queue %4.1f ms (p95 %4.1f)  wire %.3f",
					loss*100, where, r.name, c.late*simRate*8/1e6, c.late/limit, c.queue, c.q95, c.wire)
			}
			// Brutal reaches the limit too: its overshoot is dropped while the line is busy anyway, so in this model
			// it costs line bytes (wire) and a full FIFO, not goodput. Rome ties it on goodput and wins on both.
			brutal := got["brutal (HY2-brutal)"]
			c := got["lt+conf+drain+police"]
			slack := 0.003
			if !after {
				slack = 0.015 // every 16th round is an uncompensated probe
			}
			if c.late < limit*0.985 || c.late < brutal.late-slack || c.queue > brutal.queue/2 || c.wire > brutal.wire+0.001 {
				t.Errorf("loss %.0f%% %s: the proposed set %v against Brutal %v", loss*100, where, c, brutal)
			}
		}
	}
}
