package mobile

// QUIC 握手伪装 (hs track, DESIGN14 P1/P2, handoff docs/roadmap/handoff/hs.md §1): the HTTPS/3 carrier, enrollment
// over QUIC and the relay speed test send the browser persona's QUIC ClientHello, transport-parameter order and
// Initial shape. If the persona cannot be applied the HTTPS/3 attempt fails and the TCP carrier takes over; it never
// falls back to a plain QUIC handshake.

const experimentQUICPersona = "quic-persona"

// setQUICPersona is the switch, process-wide and in memory only. It stays nil, and the row unlisted, until hs's
// chrometls lands; then: func init() { setQUICPersona = chrometls.SetQUICPersona }.
var setQUICPersona func(on bool)

func init() {
	registerExperiment(experiment{
		ID:     experimentQUICPersona,
		Title:  "QUIC 握手伪装",
		Detail: "让 QUIC 握手按浏览器的样子发出；失败时改用 TCP",
		Info: "让 HTTPS/3 通道的 QUIC 握手按浏览器的样子发出。目前的参数还未与真实浏览器的采集比对，只用于测试；" +
			"未在真实审查或限速网络上验证。若握手失败会自动改用 TCP 通道。",
		Memory:     "握手的会话缓存只在内存里，不写入存储；隧道扩展进程结束时清除（断开连接不会立即清除）。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      20,
		apply:      &setQUICPersona,
	})
}
