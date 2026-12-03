package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 握手合并 (agile track, DESIGN15 I2b / DESIGN19 REL-1a, handoff docs/roadmap/handoff/agile.md): the WireGuard
// handshake initiation rides in the carrier's request flight (HTTPS/3 and the TCP carrier), to relays seen granting
// NEG cw in this process. It sends nothing a non-coalescing client would not send one round trip later, so it is
// allowed in 高安全模式 and 智能模式.

const experimentCoalesce = "coalesce"

// setCoalesce is the switch: wg.EnableCoalescing, read by tunnels opened afterwards.
var setCoalesce func(on bool) = wg.EnableCoalescing

func init() {
	registerExperiment(experiment{
		ID:     experimentCoalesce,
		Title:  "握手合并",
		Detail: "把 WireGuard 握手和连接请求一起发送，少一个往返",
		Info: "连接已确认支持的服务器时，把 WireGuard 握手和连接请求放在同一批数据里发送，预计连接时少等一个往返。" +
			"只对本次运行中已确认支持的服务器使用，所以扩展启动后的第一次连接不合并。提前发送的只是本来就要发送的握手包，不改变加密。" +
			"连接时间的改善尚未在实验室测量，也未经过实地测试。下次连接时生效。",
		Memory:     "只在内存中保留：已确认支持的服务器（最多 16 个），以及等待发送的一个握手包（最多 4 秒）。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   2, // NEG cw (core/REGISTRY.md)
		Comparable: true,
		order:      45,
		apply:      &setCoalesce,
	})
}
