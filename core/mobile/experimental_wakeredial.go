package mobile

// 唤醒后立即重连 (DESIGN19 REL-B, the app part): on wake, a Cuven Solomon connection that received nothing from the
// server for longer than the idle limit (30 s, the relay and QUIC idle timeouts) is redialled at once, instead of
// first sending a probe and waiting for the core to replace the carrier when it goes unanswered. Hysteria 2 already
// redials on that idle rule (after the backoff), since its engine cannot probe; a connection idle for less keeps today's
// probe. The extension applies it only while the connection runs Cuven Solomon (a smart pair or a fallback may move it
// to Hysteria 2) and only with a usable network (without one the core pauses the connection and resumes it in place). The routes stay installed and traffic stays
// blocked while it redials, as for any lost connection. The extension reads the switch from ExperimentalSet's result.

const experimentWakeRedial = "wake-redial"

// wakeRedialInExtension: the provider honours the switch (ios/Tunnel/PacketTunnelProvider.swift, wake()).
var wakeRedialInExtension = true

func init() {
	registerExperiment(experiment{
		ID:     experimentWakeRedial,
		Title:  "唤醒后立即重连",
		Detail: "设备唤醒时若长时间没有收到服务器数据，直接重新连接",
		Info: "设备唤醒时，如果超过 30 秒没有收到服务器的任何数据，就立即重新连接，而不是先发探测包、等它超时。" +
			"休眠期间服务器和 QUIC 的空闲超时多半已经关闭了连接，跳过等待可以更快恢复。" +
			"重新连接期间流量和现在一样保持阻断，不会从隧道外发出。代价：休眠超过约 30 秒后唤醒，几乎每次都会完整重连一次，" +
			"即使原来的连接其实还能用。每次重连都会重新建立整个连接（含 WireGuard 握手），频繁唤醒时会多耗电和流量。唤醒时没有可用网络则和现在一样，等网络恢复后再处理。" +
			"只用于 Cuven Solomon（Hysteria 2 现在也按同样的规则重连）。效果尚未在设备上测量。下次连接时生效。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      85,
		engine:     &wakeRedialInExtension,
	})
}
