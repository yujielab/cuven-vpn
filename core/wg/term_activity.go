package wg

import "time"

// Terminated flows count as inner activity (R21 mobile-2, a bug fix).
//
// The tunnel's idea of "idle" (idle.lastInner: COST-5a's local idle, 自动's window feed through WaitInner, the idle
// keepers, hibernation's timer) was fed only by WireGuard transport data. TCP-TERM's CONNECT streams and UDP-TERM's
// flows carry the device's traffic beside WireGuard, so under a TCP-only 标准 load the tunnel read as idle: the
// feed parked in WaitInner, the keepers stretched, and hibernation would have closed a carrier in use. A terminated
// flow's payload, in either direction, now marks the tunnel active, and a new terminated flow wakes a hibernated
// tunnel as a packet read for WireGuard does.

// termActivityEvery bounds the stores: a busy stream notes activity at most once per interval.
const termActivityEvery = 100 * time.Millisecond

// noteTermActivity marks the tunnel active for a terminated flow's payload. Between two stores less than
// termActivityEvery apart it is two atomic loads.
func (m *carrierManager) noteTermActivity() {
	now := time.Now()
	if !m.idle.asleep.Load() && now.UnixNano()-m.idle.lastInner.Load() < int64(termActivityEvery) {
		return
	}
	m.idle.noteInner(now)
}

// innerActive is the callback a terminated flow calls for payload it carried, or nil without a manager.
func (t *tcpTerm) innerActive() func() {
	if t == nil || t.mgr == nil {
		return nil
	}
	return t.mgr.noteTermActivity
}

// noteInner is innerActive for callers that hold the tcpTerm.
func (t *tcpTerm) noteInner() {
	if t != nil && t.mgr != nil {
		t.mgr.noteTermActivity()
	}
}

// wakeForFlow tells a hibernated tunnel that the device sent a packet of a flow TCP-TERM or UDP-TERM carries or would
// carry: a new connection's SYN, a new UDP flow, or any packet of a flow already terminated (its stream died with
// the carrier; the tunnel must be up for what follows, a reset included). One atomic load while not hibernated.
func (t *tcpTerm) wakeForFlow() {
	if t != nil && t.mgr != nil && t.mgr.hib.wakeCh != nil {
		t.mgr.hibernateWake()
	}
}

// openStreams reports whether a terminated TCP connection's CONNECT stream is open. Such a stream lives on the
// carrier: closing the carrier ends the connection, however quiet it is (R21 review G1-4).
func (t *tcpTerm) openStreams() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, flow := range t.flows {
		if flow.open {
			return true
		}
	}
	return false
}
