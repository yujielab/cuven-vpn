package mobile

// sleeper is implemented by *wg.Tunnel: local idle (DESIGN19 COST-5a).
type sleeper interface {
	Sleep()
	// Wake reports whether it replaced the carrier at once (a sleep longer than the idle timeout, REL-B).
	Wake() bool
}

// Sleep tells the engine the system is going to sleep (NEPacketTunnelProvider.sleep): the WireGuard tunnel counts
// as idle at once, so the throttle controller arms no window and WaitInner callers wait, until Wake or the next
// inner packet; IdleSeconds' sampler keeps running. Nothing changes on the wire. It reports whether the running transport takes part (HY2 does not).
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

// Wake ends Sleep (NEPacketTunnelProvider.wake). After a sleep longer than the carrier's idle timeout the tunnel
// redials at once instead of probing the old carrier first (DESIGN19 REL-B). It reports whether the running
// transport takes part.
func (e *Engine) Wake() bool {
	quiet()
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	if s, ok := live.tunnel.(sleeper); ok {
		s.Wake()
		return true
	}
	return false
}
