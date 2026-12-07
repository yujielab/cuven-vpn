package netpath

import (
	"sync"
	"time"
)

// CarrierMemory is a per-network memory of what the carrier race learned, for clients outside core/wg (the Rome
// client, ROME-CLIENT §6): whether QUIC was blocked on a network, so the next dial there goes straight to TCP, and the
// network's last round trip, for the race's head start. Keys are Hint.Key(); the empty key (unknown network) is never
// remembered. It is in memory only, bounded, and safe for concurrent use.
type CarrierMemory struct {
	mu   sync.Mutex
	nets map[string]*networkMemory
	// order is the networks oldest first, for eviction.
	order []string
}

type networkMemory struct {
	blockedUntil time.Time
	rtt          time.Duration
}

const (
	// QUICBlockedFor is how long a network that blocked QUIC dials TCP alone: then QUIC is tried again (first, with
	// TCP after the head start), so a network that stops blocking is found within this bound.
	QUICBlockedFor = 10 * time.Minute
	// maxNetworks bounds the memory: the oldest network is dropped first.
	maxNetworks = 32
)

// QUICBlocked reports whether QUIC failed on network recently enough that TCP should be dialed alone.
func (m *CarrierMemory) QUICBlocked(network string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.nets[network]
	return n != nil && now.Before(n.blockedUntil)
}

// SetQUICBlocked records the outcome of a race on network: blocked when QUIC failed and TCP carried the connection,
// cleared when QUIC connected.
func (m *CarrierMemory) SetQUICBlocked(network string, blocked bool, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.network(network, blocked)
	if n == nil {
		return
	}
	if blocked {
		n.blockedUntil = now.Add(QUICBlockedFor)
	} else {
		n.blockedUntil = time.Time{}
	}
}

// RTT returns network's smoothed round trip (SetRTT), or 0.
func (m *CarrierMemory) RTT(network string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := m.nets[network]; n != nil {
		return n.rtt
	}
	return 0
}

// SetRTT folds a connected carrier's RTT into network's: the first sample as is, then an EWMA (7/8 old, 1/8 new),
// so one slow connection does not stretch the next race's head start (R3).
func (m *CarrierMemory) SetRTT(network string, rtt time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.network(network, rtt > 0)
	if n == nil || rtt <= 0 {
		return
	}
	if n.rtt == 0 {
		n.rtt = rtt
	} else {
		n.rtt = (7*n.rtt + rtt) / 8
	}
}

// network returns network's entry, creating it when create (dropping the oldest over maxNetworks); nil for the
// unknown network, or when absent and not created. m.mu is held.
func (m *CarrierMemory) network(network string, create bool) *networkMemory {
	if network == "" {
		return nil
	}
	if n := m.nets[network]; n != nil || !create {
		return n
	}
	if m.nets == nil {
		m.nets = map[string]*networkMemory{}
	}
	if len(m.order) >= maxNetworks {
		delete(m.nets, m.order[0])
		m.order = m.order[1:]
	}
	n := &networkMemory{}
	m.nets[network] = n
	m.order = append(m.order, network)
	return n
}
