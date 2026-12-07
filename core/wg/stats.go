package wg

import (
	"crypto/tls"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// WireStats reports the carriers' bytes on the network (QUIC packets without
// UDP and IP headers on HTTPS/3, TLS bytes on TCP), cumulative across carrier
// swaps, and the current carrier's RTT estimates for the app's traffic
// monitor. The plain UDP carrier cannot measure them: ok is false and the
// other values are zero. While the carrier is replaced the RTTs are zero. It
// never blocks and is safe to call concurrently with every other method,
// including Close.
func (t *Tunnel) WireStats() (sent, received uint64, smoothedRTT, minRTT time.Duration, ok bool) {
	if t.mgr == nil || t.mgr.allowed[CarrierUDP] {
		return 0, 0, 0, 0, false
	}
	sent, received, smoothedRTT, minRTT = t.mgr.wireTotals()
	return sent, received, smoothedRTT, minRTT, true
}

// KeyExchange returns the TLS key exchange group the current (or, while it
// is replaced, the last) carrier negotiated, or 0 for the plain UDP carrier.
func (t *Tunnel) KeyExchange() tls.CurveID {
	if t.mgr == nil || t.mgr.allowed[CarrierUDP] {
		return 0
	}
	return t.mgr.keyExchange()
}

// Counters returns the tunnel's cumulative counters for the app's monitor.
func (t *Tunnel) Counters() netpath.Counters {
	if t.mgr == nil {
		return netpath.Counters{}
	}
	coverSent, coverReceived := t.obf.coverBytes()
	capsules, capsuleDrops, datagrams := t.mgr.capsuleTotals()
	f := t.FEC()
	return netpath.Counters{
		PaddingBytesSent:     t.mgr.paddingSent.Load(),
		PaddingBytesReceived: t.mgr.paddingReceived.Load(),
		CoverBytesSent:       clampCounter(coverSent),
		CoverBytesReceived:   clampCounter(coverReceived),
		CarrierReconnects:    t.mgr.reconnects.Load(),
		PathMigrations:       t.mgr.migrations.Load(),
		CarrierFallbacks:     t.mgr.fallbacks.Load(),
		CapsulesSent:         clampCounter(capsules),
		CapsuleDrops:         clampCounter(capsuleDrops),
		DatagramsSent:        clampCounter(datagrams),
		SplitPiecesSent:      t.mgr.splitSent.Load(),
		SplitPiecesReceived:  t.mgr.splitReceived.Load(),
		SplitIncomplete:      t.mgr.splitIncomplete.Load(),
		FECRepairsSent:       int64(f.RepairsSent),
		FECRepairBytes:       int64(f.RepairBytes),
		FECRetransmits:       int64(f.Retransmits),
		FECRecovered:         int64(f.Recovered),
		FECOverBudget:        int64(f.OverBudget),
		FECLevel:             int64(f.Level),
	}
}

func clampCounter(u uint64) int64 {
	return int64(min(u, 1<<63-1))
}

// DataReport is the tunnel's per-direction report of non-payload bytes by
// source (cover/budget.go, ROADMAP16 decision 33): what the 混淆强度 hint
// totals. Counters only; nothing per packet.
type DataReport struct {
	// Up and Down are bytes per cover.Source.
	Up, Down                   [cover.NumSources]uint64
	PayloadUp, PayloadDown     uint64
	OverTodayUp, OverTodayDown float64 // Bytes of post-stage-11 sources per payload byte.
}

// DataReport returns the report, all zero at 关闭 (no obfuscation). It never
// blocks and is safe to call concurrently with every other method.
func (t *Tunnel) DataReport() DataReport {
	l := t.obf.dataLedger()
	var r DataReport
	if l == nil {
		return r
	}
	for src := range cover.NumSources {
		r.Up[src] = l.Bytes(cover.Upstream, src)
		r.Down[src] = l.Bytes(cover.Downstream, src)
	}
	r.PayloadUp, r.PayloadDown = l.Payload(cover.Upstream), l.Payload(cover.Downstream)
	r.OverTodayUp, r.OverTodayDown = l.OverToday(cover.Upstream), l.OverToday(cover.Downstream)
	return r
}

// ThrottleView returns a copy of the throttle controller's latest windows on
// the current QUIC carrier, newest first (DESIGN17 E5, the input of 自动):
// no windows while QUIC is not the current carrier or before the first window
// closes. Trial
// and TCPBetter are read for the current network at the call. It never blocks
// on the supervisor.
func (t *Tunnel) ThrottleView() ThrottleView {
	if t == nil || t.mgr == nil {
		return ThrottleView{}
	}
	m := t.mgr
	network := m.currentHint().Key()
	out := ThrottleView{TCPBetter: m.caches.memory.activeVerdict(network, time.Now()) == verdictTCPBetter}
	v := m.throttleView.Load()
	if v == nil {
		return out
	}
	out.Trial = v.trialNetwork != "" && v.trialNetwork == network
	out.Closed, out.Recent = v.Closed, append([]WindowView(nil), v.Recent...)
	// The windows describe the QUIC carrier they were measured on: none while another carrier carries (the
	// supervisor keeps them for a return to QUIC, but they say nothing about TCP or UDP).
	if ac := m.current.Load(); ac != nil && ac.conn.kind() == CarrierHTTPS3 {
		out.Windows = append([]WindowView(nil), v.Windows...)
		out.Suspicion = v.Suspicion
	}
	return out
}
