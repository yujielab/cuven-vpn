package mobile

// TCP 分段适配 (DESIGN17 D17-A5, edge `core/internal/synedit`): while the HTTPS/3 carrier cannot carry a full-size
// envelope, new TCP connections get one fixed, smaller MSS (MSSLow4 / MSSLow6). Sites can then learn one more bit,
// so it is offered in 标准 only: never in 高安全模式 or 智能模式.

const experimentSegmentFit = "segment-fit"

// setSegmentFit is the switch: nil until decide wires the engine's `synedit` slot (REGISTRY §10) over edge's editor
// and hs's patch 20. The row is listed only once it is set.
var setSegmentFit func(on bool)

func init() {
	registerExperiment(experiment{
		ID:     experimentSegmentFit,
		Title:  "TCP 分段适配",
		Detail: "HTTP/3 放不下完整数据报时，新 TCP 连接用较小分段",
		Info: "当前网络放不下完整的 HTTP/3 数据报时，新 TCP 连接改用较小的固定分段。网站可能因此看出你的网络允许的包长较小。\n" +
			"连接 10 秒后，如果 HTTP/3 通道仍放不下完整大小的数据报，新 TCP 连接的分段改用一个固定的较小值" +
			"（IPv4 1114 字节，IPv6 1094 字节），让它们不必改走可靠的备用通道。只有这一个值，不学习也不保存；" +
			"已有的连接不变，TCP 和 UDP 通道不受影响。尚未经过实地测试。下次连接时生效。",
		Memory:     "不保留任何数据：只读取当前连接已有的数据报大小上限。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:     "高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征。",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      60,
		apply:      &setSegmentFit,
	})
}
