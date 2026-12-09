package mobile

// UDP 加速 (UDP-TERM, docs/design/UDP-TERM.md; wg/udpterm.go, the relay's -udp-termination): in 标准模式 on the
// HTTPS/3 carrier, with TCP 加速 in effect, the device's non-DNS UDP flows (apps' own QUIC included) are carried
// to the relay one CONNECT-UDP request each, and the relay sends them on from its own UDP socket. 实验性, off by
// default; never in 高安全模式, 智能模式 or 优先 TCP. The relay grants utm only with -udp-termination; without the
// grant nothing changes. The lab's CUVEN_R18_UDPTERM=1 takes the same code path as the switch.

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const experimentUDPTerm = "udp-term"

// The row's honest claims, pinned by TestUDPTermClaims.
const (
	// The relay sends each UDP flow on itself: it holds the flow's destination, port and datagrams in its memory
	// (QUIC and other encryption inside stay end to end), as TCP 加速 does for TCP. 高安全模式 keeps it all end to end.
	udpTermSees     = "服务器代为发送设备的 UDP 数据：它在自己的内存中能看到每条 UDP 流的目标地址、端口和数据报（QUIC 等加密内容仍是端到端加密的），和「TCP 加速」对 TCP 一样；网站看到的是服务器的 UDP 端口。高安全模式下所有流量仍保持端到端经 WireGuard 传输。"
	udpTermRelay    = "需要服务器开启 -udp-termination 和 -tcp-termination，否则和现在一样。"
	udpTermScope    = "只影响 DNS 以外的 UDP（包括应用自己的 QUIC），并且只在「TCP 加速」生效时。DNS、ICMP 仍经 WireGuard。服务器暂时不能代发时，该 UDP 流照常经 WireGuard 发送。通道重连或切换时，代发中的 UDP 流会换一个服务器端口（QUIC 会自动迁移）。"
	udpTermMemory   = "不写入存储：代发中的 UDP 流（目标地址和端口）只在隧道扩展的内存中，流结束后即删除；服务器也只在内存中处理它们，只保留总数计数。"
	udpTermMeasured = "尚未经过实验室或实地测试。"
)

// udpTermination is the switch, process-wide and in memory only, read at each Cuven Solomon start (engine.go).
var udpTermination atomic.Bool

// udpTermConfig is a Cuven Solomon start's Config.UDPTermination: only with TCP 加速 in effect (标准, HTTPS/3, never
// 高安全 or 智能, which tcpTermConfig already checks), never with 优先 TCP, and only with the switch or the lab's
// CUVEN_R18_UDPTERM=1.
func udpTermConfig(termOn bool, preference int64) bool {
	return termOn && preference != transportPreferTCP && (udpTermination.Load() || wg.UDPTermFromEnv())
}

// setUDPTermination is the row's seam.
var setUDPTermination = func(on bool) { udpTermination.Store(on) }

func init() {
	registerExperiment(experiment{
		ID:       experimentUDPTerm,
		Title:    "UDP 加速",
		Detail:   "由服务器代为发送 UDP（含 QUIC），减少每个数据包的开销",
		Info:     udpTermSees + udpTermRelay + udpTermScope + udpTermMeasured + "只用于 HTTP/3 通道，不用于优先 TCP。下次连接时生效。",
		Memory:   udpTermMemory,
		Section:  experimentSectionConnection,
		Requires: []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes: []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:   "高安全模式和智能模式下不可用",
		RelayBit: int(cuventransport.NegUtm),
		// Built in for 标准 (lead, SGT 12/9), as TCP 加速: on by default where its exclusions allow (never 高安全 or
		// 智能, which are relay-blind), with its loss repair (wg asks NEG ufec with utm). Never a 对比测试 arm: it lets
		// the relay see each UDP flow's destination and datagrams.
		DefaultOn:  true,
		Comparable: false,
		order:      97,
		apply:      &setUDPTermination,
	})
}
