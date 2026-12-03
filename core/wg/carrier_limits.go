package wg

import "time"

// CarrierLimits is what the synedit slot (DESIGN17 D17-A5) reads of the current carrier: its kind, the largest
// DATAGRAM payload it can send now in each direction, and how long it has been current. Numbers only.
type CarrierLimits struct {
	// Carrier is the current carrier's kind; OK is false when there is none.
	Carrier Carrier
	OK      bool
	// Up is the largest DATAGRAM payload the carrier can send now (quic-go's current value, patch 20), 0 when unknown
	// or not HTTPS/3. Down is the relay's: until the relay reports it (a future prs TLV), Up stands in for it, an
	// assumption the design states (paths are often, not always, symmetric).
	Up, Down int
	// Age is the time since the carrier became current (a migration keeps it; a new carrier restarts it).
	Age time.Duration
}

// datagramPayloader is implemented by carriers whose QUIC connection reports its current maximum DATAGRAM payload
// (patch 20's Conn.MaxDatagramPayload, threaded through wg/https3.go by hs).
type datagramPayloader interface{ maxDatagramPayload() int }

// CarrierLimits returns the current carrier's limits and age. It never blocks.
func (t *Tunnel) CarrierLimits() CarrierLimits {
	if t.mgr == nil {
		return CarrierLimits{}
	}
	return t.mgr.carrierLimits(time.Now())
}

func (m *carrierManager) carrierLimits(now time.Time) CarrierLimits {
	ac := m.current.Load()
	if ac == nil {
		return CarrierLimits{}
	}
	limits := CarrierLimits{Carrier: ac.conn.kind(), OK: true, Age: max(0, now.Sub(ac.installed))}
	if p, ok := ac.conn.(datagramPayloader); ok && limits.Carrier == CarrierHTTPS3 {
		limits.Up = max(0, p.maxDatagramPayload())
		limits.Down = limits.Up
	}
	return limits
}
