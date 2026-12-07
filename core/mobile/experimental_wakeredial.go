package mobile

// 唤醒后立即重连 (DESIGN19 REL-B): the core owns the wake redial (agile's Engine.SetWakeRedial, core/mobile/idle.go and
// wg/idle.go). The extension sets it from this switch at each engine start and calls Engine.Sleep/Wake; on Wake after
// a sleep that outlasted the carrier's idle timeout (the QUIC idle timeout, 30 s, on HTTPS/3; the relay's
// -idle-timeout, 60 s by default, on TCP and UDP) the tunnel replaces that carrier at once instead of probing it, and
// keeps the engine and its WireGuard session. A carrier installed, or migrated with the relay's validation, since the
// sleep began is kept. The extension still runs today's probe after every wake (until agile's Engine.Wake reports
// whether the core asked for the redial: then only when it did not; held in the app, docs/roadmap/handoff/app.md);
// Hysteria 2 keeps today's rule. The extension reads the switch from ExperimentalSet's result.

// The row's claims, pinned by TestWakeRedialClaims.
const (
	// The 60 s is the client's assumption of the relay's default -idle-timeout (agile): a relay set longer still gets the
	// redial after 60 s. Without a usable path at wake, the supervisor keeps the pending redial and runs it on the next
	// usable network, unless the carrier is fresh since the sleep or the system sleeps again (agile,
	// TestWakeRedialWaitsForNetwork).
	wakeRedialWhen = "设备唤醒时，如果休眠时间超过连接通道的空闲超时（HTTP/3 通道 30 秒；TCP 和 UDP 通道按服务器的默认设置 60 秒计），" +
		"就立即换一条新的通道，而不是先发探测包、等它超时。唤醒时没有可用网络，则在网络恢复后立即更换通道。"
	// After a sleep past WireGuard's key lifetime (about 3 min) wireguard-go handshakes again on the first packet anyway,
	// with or without the redial.
	wakeRedialKeeps = "只更换外层通道，WireGuard 会话保持不变，换通道本身不会多一次 WireGuard 握手；" +
		"休眠后已经换过的通道、或已由服务器确认迁移的 HTTP/3 通道不会再换。"
	wakeRedialCost = "代价：休眠超过空闲超时后唤醒，几乎每次都会换一次通道，即使原来的通道其实还能用；频繁唤醒时会多一些耗电和流量。"
)

const experimentWakeRedial = "wake-redial"

// wakeRedialInExtension: the provider honours the switch (ios/Tunnel/PacketTunnelProvider.swift, wake()).
var wakeRedialInExtension = true

func init() {
	registerExperiment(experiment{
		ID:     experimentWakeRedial,
		Title:  "唤醒后立即重连",
		Detail: "设备唤醒时若休眠超过空闲超时，直接换一条新的连接通道",
		Info: wakeRedialWhen + "休眠期间服务器多半已经关闭了原来的通道，跳过等待可以更快恢复。" + wakeRedialKeeps +
			"换通道期间流量不会从隧道外发出。" + wakeRedialCost +
			"只用于 Cuven Solomon（Hysteria 2 和现在一样）。效果尚未在设备上测量。下次连接时生效。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      85,
		engine:     &wakeRedialInExtension,
	})
}
