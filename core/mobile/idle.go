package mobile

// sleeper is implemented by *wg.Tunnel: local idle (DESIGN19 COST-5a).
type sleeper interface {
	Sleep()
	Wake()
}

// Sleep tells the engine the system is going to sleep (NEPacketTunnelProvider.sleep): the WireGuard tunnel counts
// as idle at once, so the samplers stop ticking and the throttle controller arms no window, until Wake or the next
// inner packet. Nothing changes on the wire. It reports whether the running transport takes part (HY2 does not).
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

// Wake ends Sleep (NEPacketTunnelProvider.wake). It reports whether the running transport takes part.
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
