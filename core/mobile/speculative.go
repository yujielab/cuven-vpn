package mobile

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The speculative first flight (r18 cold connect; wg/tcpterm_speculative.go; off by default). With the switch on,
// in 标准模式 with TCP 加速 on the HTTP/3 carrier, to a server that granted it last time, a Cuven Solomon start
// returns as soon as the connection to the server is authenticated, and the device's first TCP connections leave in
// the same flight as the carrier request: one round trip less to the first byte after a cold start. Until the
// server's answer and the WireGuard handshake arrive, the tunnel is in the state it is in during a reconnect:
// nothing leaves outside it. If the rest of the start fails, the session ends as a tunnel that fails later does.
//
// The core stores nothing: the app keeps one bit per saved server (RelayGrantedSpeculative after a start) and gives
// it back before the next start (SetRelayGrantedSpeculative).

// relayGrantedSpeculative is SetRelayGrantedSpeculative's value, process-wide, read at each Cuven Solomon start.
var relayGrantedSpeculative atomic.Bool

// SetSpeculativeFirstFlight turns the speculative first flight on or off for the next start. Off by default.
func SetSpeculativeFirstFlight(on bool) {
	quiet()
	wg.SetSpeculativeFirstFlight(on)
}

// SetRelayGrantedSpeculative tells the core whether the server of the next start granted the speculative first
// flight the last time the app connected to it (RelayGrantedSpeculative). False, the next start is unchanged.
func SetRelayGrantedSpeculative(granted bool) {
	quiet()
	relayGrantedSpeculative.Store(granted)
}

// speculativeConfig is a Cuven Solomon start's Config.RelayGrantedSpeculative: only with TCP 加速 in effect (标准模式,
// HTTP/3, never 高安全模式 or 智能模式: tcpTermConfig).
func speculativeConfig(termOn bool) bool { return termOn && relayGrantedSpeculative.Load() }

// RelayGrantedSpeculative reports whether the running session's server granted the speculative first flight, for
// the app to keep with the saved server. False while no carrier is connected.
func (e *Engine) RelayGrantedSpeculative() bool {
	quiet()
	live := e.current()
	if live == nil {
		return false
	}
	type grants interface {
		RelayGranted() cuventransport.NegSet
	}
	for _, v := range []any{live.transport, live.tunnel} {
		if g, ok := v.(grants); ok && g != nil {
			return g.RelayGranted().Has(cuventransport.NegSpc)
		}
	}
	return false
}

// RelayGrantedSpeculative reports SetRelayGrantedSpeculative's remembered bit (the lab's switch dump).
func RelayGrantedSpeculative() bool { return relayGrantedSpeculative.Load() }
