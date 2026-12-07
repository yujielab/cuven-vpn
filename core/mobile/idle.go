package mobile

// sleeper is implemented by *wg.Tunnel: local idle (DESIGN19 COST-5a).
type sleeper interface {
	Sleep()
	// Wake reports whether it replaced the carrier at once (with redial, after a sleep longer than the idle
	// timeout, REL-B).
	Wake(redial bool) bool
}

// Sleep tells the engine the system is going to sleep (NEPacketTunnelProvider.sleep): the WireGuard tunnel counts
// as idle at once, so the throttle controller arms no window and WaitInner callers wait, until Wake or the next
// inner packet; IdleSeconds' sampler keeps running. Nothing changes on the wire. It reports whether the running
// transport takes part (HY2 does not).
func (e *Engine) Sleep() bool {
	quiet()
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	if s, ok := live.tunnel.(sleeper); ok {
		s.Sleep()
		return true
	}
	return false
}

// WakeRedialAsked reports whether the last Wake asked the tunnel for a wake redial (DESIGN19 REL-B). When it did,
// the core recovers the connection itself: it redials, keeps a carrier that is fresh since the sleep, or redials when
// a usable network returns; so the extension skips its own post-wake check exactly then. False after a Wake that
// did nothing (HY2, the switch off, a short sleep, no Sleep pending) and before any Wake.
func (e *Engine) WakeRedialAsked() bool {
	quiet()
	return e.wakeRedialAsked.Load()
}

// SetWakeRedial is the 唤醒后立即重连 switch (DESIGN19 REL-B), off by default: with it on, Wake after a sleep longer
// than the carrier's idle timeout replaces the carrier at once instead of probing the old one first (about 0.3 s to
// the first packet on loopback, against 1.8 s through the stall watchdog), keeping the engine. The core owns the
// wake redial: the extension sets this from the switch and calls Sleep and Wake, and does not reconnect the engine
// on wake itself for Cuven Solomon. It applies to the next Wake.
func (e *Engine) SetWakeRedial(on bool) {
	quiet()
	e.wakeRedial.Store(on)
}

// Wake ends Sleep (NEPacketTunnelProvider.wake). With SetWakeRedial on, after a sleep longer than the carrier's idle
// timeout the tunnel redials at once (DESIGN19 REL-B); otherwise it only ends Sleep. It reports whether the running
// transport takes part.
func (e *Engine) Wake() bool {
	quiet()
	e.wakeRedialAsked.Store(false)
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	if s, ok := live.tunnel.(sleeper); ok {
		e.wakeRedialAsked.Store(s.Wake(e.wakeRedial.Load()))
		return true
	}
	return false
}
