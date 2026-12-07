package mobile

// 确认包整形 (DESIGN19 anti-classification, the inner ACK stream; core/internal/ackthin Holder in wg.Tunnel.WritePacket):
// during downloads the device's pure TCP ACKs of a busy flow wait at most 2 ms for a successor, which replaces them; one ACK leaves per
// 2–3 segments acknowledged (mean 2.3, the plain HTTP/3 profile's 0.44 ACKs per data packet), so the uplink carries
// fewer small packets at a browser's rate. Duplicate ACKs, data and the first ACK after a quiet spell are never held.
//
// Default on in 标准模式 on Cuven Solomon (WireGuard) carriers; off in 高安全模式 and 智能模式 until measured. The
// 实验性功能 row is an opt-out ("ack-shape-off"), because ExperimentalSet turns every unchosen switch off at each
// start; the engine reads it at each start.

import (
	"sync/atomic"
)

const experimentACKShapeOff = "ack-shape-off"

// ackShapeOff is the opt-out, process-wide and in memory only.
var ackShapeOff atomic.Bool

var setACKShapeOff = ackShapeOff.Store

// ackShapeOn reports whether a Cuven Solomon start shapes its ACKs: not opted out, and in 标准 (not 高安全模式, not
// 智能模式, the last ExperimentalSet's condition). The tunnel does the work (wg.Config.NoACKShape).
func ackShapeOn(highSecurity bool) bool {
	return !ackShapeOff.Load() && !highSecurity && !experimentsSmart.Load()
}

func init() {
	registerExperiment(experiment{
		ID:     experimentACKShapeOff,
		Title:  "关闭确认包整形",
		Detail: "下载时不再合并纯 TCP 确认包",
		Info: "默认在标准模式下，下载时把同一连接的纯 TCP 确认包最多等待 2 毫秒并合并，每确认 2–3 个数据包才发送一个，接近浏览器 HTTP/3 的确认频率，使上行的小包更少。" +
			"重复确认包、数据包和连接空闲后的第一个确认包从不等待。打开本项恢复逐个发送。效果未经实地测量。下次连接时生效。",
		Memory:     "只在内存中保留最近 32 条连接的地址、端口和最后一个确认包，连接空闲后覆盖。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      42,
		apply:      &setACKShapeOff,
	})
}
