//go:build sim

package wg

import "time"

// SimCounters are the current carrier's cumulative counters as the throttle controller reads them, for the Cuven
// Sim's windows (builds with the tag sim only).
type SimCounters struct {
	Carrier                         string
	PacketsSent, PacketsLost        uint64
	PacketsReceived, PacketsMissing uint64
	BytesSent, BytesReceived        uint64
	SRTT, MinRTT                    time.Duration
}

// SimCounters returns the current carrier's counters; ok is false while the tunnel reconnects.
func (t *Tunnel) SimCounters() (SimCounters, bool) {
	if t.mgr == nil {
		return SimCounters{}, false
	}
	ac := t.mgr.current.Load()
	if ac == nil {
		return SimCounters{}, false
	}
	s := ac.conn.stats()
	return SimCounters{
		Carrier: ac.conn.kind().String(), PacketsSent: s.packetsSent, PacketsLost: s.packetsLost,
		PacketsReceived: s.packetsReceived, PacketsMissing: s.packetsMissing,
		BytesSent: s.bytesSent, BytesReceived: s.bytesReceived, SRTT: s.srtt, MinRTT: s.minRTT,
	}, true
}
