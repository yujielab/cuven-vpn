package mobile

// SetDialFirst turns on D17-A2b's dial-first for the engine's next Cuven Rome session: a connect() through the tunnel
// completes only once the server has opened the connection to its target, and fails with a reset before any
// handshake when the target refuses, is unreachable or does not answer. Off (the default) a connect() is accepted at
// once and reset if the open then fails. 实验性: the app row 「连接前先确认目标（实验性）」 (handoff/dns.md §7). The
// 例外网络 layer takes the same switch in NewBypass's "dialFirst".
func (e *Engine) SetDialFirst(on bool) {
	quiet()
	e.dialFirst.Store(on)
}
