package mobile

// 精简确认包 (edge track, D14-P7 / X8, handoff docs/roadmap/handoff/edge.md): during downloads, pure TCP ACKs that a
// later ACK of the same batch covers are dropped before they are encrypted. WireGuard carriers only; from the next
// connection.

const experimentACKThinning = "ack-thinning"

// setACKThinning is the switch: edge's ackThinning (engine.go), read by sessions started afterwards. The row is
// listed once the extension hands its start to ExperimentalSet (experimentsReachExtension).
var setACKThinning func(on bool) = ackThinning.Store

func init() {
	registerExperiment(experiment{
		ID:     experimentACKThinning,
		Title:  "精简确认包",
		Detail: "下载时去掉被覆盖的纯 TCP 确认包，可减少上行包数",
		Info: "下载时把同一批里被后一个确认包覆盖的纯 TCP 确认包去掉，减少上行包数。不延迟、不改变顺序、不影响加密。" +
			"只在实验室用 Linux 和 gVisor 测过：上行包数减少 0–34%，下载速度不变；对真实网络和识别系统的效果未经验证。下次连接时生效。",
		Memory:     "不保留任何数据：只比较同一批里待发送的数据包。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      30,
		apply:      &setACKThinning,
	})
}
