package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 握手合并 (agile track, DESIGN15 I2b / DESIGN19 REL-1a, handoff docs/roadmap/handoff/agile.md): the WireGuard
// handshake initiation rides in the carrier's request flight (HTTPS/3 and the TCP carrier), to every relay: the
// compatibility matrix (wg/oldrelay_test.go: c18e88d, caa0d38 and the released v0.2.0 and v0.1.1, all from before
// request-flight capsules) showed older relays handle it as today. It sends nothing a non-coalescing client would not
// send one round trip later, but the first flight's shape changes (one more capsule, about 200 bytes, leaving one
// round trip earlier) and the opening classifier cell has not measured that, so 高安全模式 refuses it (Excludes,
// enforced by ExperimentalSet). 智能模式 allows it.

const experimentCoalesce = "coalesce"

// agile's 988fe81d makes the relay's -coalesced-handshake a real switch. A relay whose negotiation leaves cw out is
// remembered, in the process's memory only (at most 16 relays with the grants, oldest dropped first), and not
// coalesced to again until the tunnel extension restarts; the first contact to a relay still coalesces
// (coalesceFirstContact), which is why the row needs no relay bit. Pinned by TestCoalesceNeedsNoRelayGrant.
const (
	coalesceRelayOff = "服务器在协商中表示不接受时（运营者关闭 -coalesced-handshake），之后（隧道扩展重新启动前）连接该服务器不再合并；" +
		"第一次连接仍会合并，旧版服务器也能正常处理。"
	coalesceMemory = "只在内存中保留：已确认支持或不接受的服务器（最多 16 个），以及等待发送的一个握手包（最多 4 秒）。"
)

// setCoalesce is the switch: wg.EnableCoalescing, read by tunnels opened afterwards.
var setCoalesce func(on bool) = wg.EnableCoalescing

func init() {
	registerExperiment(experiment{
		ID:     experimentCoalesce,
		Title:  "握手合并",
		Detail: "把 WireGuard 握手和连接请求一起发送，少一个往返",
		Info: "把 WireGuard 握手和连接请求放在同一批数据里发送，连接时少等一个往返。旧版服务器也能正常处理（已在实验室用旧版本验证）。" +
			coalesceRelayOff +
			"提前发送的只是本来就要发送的握手包，不改变加密。实验室在 100 ms 往返延迟下测得：HTTP/3 连接约从 318 ms 降到 218 ms，" +
			"TCP 连接约从 418 ms 降到 308 ms；尚未经过实地测试。" +
			"连接开始时多一个约 200 字节的数据块，流量特征的变化尚未测量。默认开启，高安全模式下也使用。下次连接时生效。",
		Memory:   coalesceMemory,
		Section:  experimentSectionConnection,
		Requires: []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		// REL-1a (DESIGN19 §2.6): allowed in 高安全 and 智能, on by default (the Solomon push).
		DefaultOn: true,
		// No relay bit: the client coalesces to every relay (wg/opening.go coalesceFirstContact), so the app must not
		// add 「需要服务器支持」. A relay's cw grant (NEG bit 2) only tells the client it accepts it.
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      45,
		apply:      &setCoalesce,
	})
}
