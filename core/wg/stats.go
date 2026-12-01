package wg

import (
	"crypto/tls"
	"time"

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
	return netpath.Counters{
		PaddingBytesSent:     t.mgr.paddingSent.Load(),
		PaddingBytesReceived: t.mgr.paddingReceived.Load(),
		CoverBytesSent:       clampCounter(coverSent),
		CoverBytesReceived:   clampCounter(coverReceived),
		CarrierReconnects:    t.mgr.reconnects.Load(),
		PathMigrations:       t.mgr.migrations.Load(),
		CarrierFallbacks:     t.mgr.fallbacks.Load(),
	}
}

func clampCounter(u uint64) int64 {
	return int64(min(u, 1<<63-1))
}
