package wg

import (
	"fmt"
	"os"
	"sync/atomic"
	"time"
)

// labReliableDebug is a lab aid (R18 robustness): a file every HTTPS/3 carrier connected afterwards appends one
// line per second to (its outer connection, its send queue and its reliable or loss-repair counters). Empty: off.
var labReliableDebug atomic.Pointer[string]

// LabReliableDebug sets labReliableDebug. Never set by the app.
func LabReliableDebug(path string) { labReliableDebug.Store(&path) }

func (s *https3Carrier) labDebugLoop(m *carrierManager) {
	p := labReliableDebug.Load()
	if p == nil || *p == "" {
		return
	}
	f, err := os.OpenFile(*p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	start := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastSent, lastRecv, lastLost, lastPkts uint64
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		st := s.conn.ConnectionStats()
		overflow, codel := s.queue.Drops()
		line := fmt.Sprintf("client +%.0fs up=%.2fMbit down=%.2fMbit cwnd=%d srtt=%s min=%s sentpk=%d lost=%d(+%d of %d) sendq=%d drops(of=%d codel=%d) capsules=%d capdrop=%d dgrams=%d unsent=%d reliable=%v",
			time.Since(start).Seconds(), float64(st.BytesSent-lastSent)*8/1e6, float64(st.BytesReceived-lastRecv)*8/1e6,
			st.CongestionWindow, st.SmoothedRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond), st.PacketsSent, st.PacketsLost,
			st.PacketsLost-lastLost, st.PacketsSent-lastPkts, s.queue.DataQueued(), overflow, codel, s.capsules.Load(), s.capsuleDrops.Load(),
			s.datagrams.Load(), s.stream.UnsentBytes(), s.reliable)
		lastSent, lastRecv, lastLost, lastPkts = st.BytesSent, st.BytesReceived, st.PacketsLost, st.PacketsSent
		if m != nil {
			c := &m.fecCounters
			line += fmt.Sprintf(" fec(repairs=%d retx=%d recovered=%d nacks=%d outofring=%d localdrops=%d)", c.RepairsSent.Load(),
				c.Retransmits.Load(), c.Recovered.Load(), c.NacksSent.Load(), c.NackOutOfRing.Load(), c.LocalDrops.Load())
			if ac := m.current.Load(); ac != nil && ac.fec != nil {
				held, filled, expired := ac.fec.OrderStats()
				line += fmt.Sprintf(" ord(level=%d held=%d filled=%d expired=%d loss=%.3f)", ac.fec.Level(), held, filled, expired, ac.fec.LossRate())
			}
		}
		s.cc.mu.Lock()
		lt := s.cc.lt
		s.cc.mu.Unlock()
		if r, ok := lt.(interface{ LabPacingRate() float64 }); ok && lt != nil {
			line += fmt.Sprintf(" pace=%.2fMbit floor=%.3f", r.LabPacingRate()*8/1e6, lt.AmbientLoss())
		}
		cc := s.uplinkCCStatus()
		line += fmt.Sprintf(" cc=%v/%v", cc.Requested, cc.InEffect)
		fmt.Fprintln(f, line)
	}
}
