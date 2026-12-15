package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 闲置时减少心跳 (agile, DESIGN19 COST-5a follow-up, handoff docs/roadmap/handoff/agile.md): wg.EnableIdleKeepers.
// Once the tunnel is idle, the keepers' silences widen over a randomized 30–120 s ramp to 18–26 s, then the WireGuard
// keepalive is the single keeper and the health probe rides it; the first inner packet restores today's rhythm. It
// acts only with cover on (平衡 or 强): with cover off there are no cover keepers to merge.
//
// Gate (tlab, n=3 interleaved, medians, Solomon HTTPS/3 平衡, 600 s idle window, build c01a152c): wakes 534 → 180 per
// hour, idle bytes 2.36 → 1.27 KB/min, radio-on 447 → 151 s per 600 s, no rekey burst in either arm. Not measured on a
// device (NAT bindings on cellular may time out sooner), so it ships 实验性 and off (DECISIONS #3). The idle rhythm
// changes and no classifier cell compares it with today's, so 高安全模式 refuses it.

const experimentIdleKeepers = "idle-keepers"

// setIdleKeepers is the switch, read by tunnels as they go idle.
var setIdleKeepers func(on bool) = wg.EnableIdleKeepers

func init() {
	registerExperiment(experiment{
		ID:     experimentIdleKeepers,
		Title:  "闲置时减少心跳",
		Detail: "隧道闲置时合并保活包、拉长间隔，减少唤醒手机无线模块的次数",
		Info: "隧道一段时间没有流量后，逐步把保活包的间隔拉长到 18–26 秒，并把几种保活合并成一种，健康检查也跟着它一起发送；" +
			"有新流量时立即恢复原来的节奏。实验室测得闲置时每小时唤醒次数约从 534 降到 180，闲置流量约减少一半；" +
			"尚未在设备上测量，部分移动网络可能更早断开闲置连接。只在掩护流量开启（平衡或强）时起作用。" +
			"闲置时的流量节奏会改变，尚未测量对流量特征的影响，所以高安全模式下不使用。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		Excludes:   []string{experimentHighSecurity},
		Locked:     "高安全模式下不可用：闲置时流量节奏的变化尚未测量。",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		// Built in for 标准 and 智能 (docs/research/solomon-builtin.md); 高安全 keeps today's idle rhythm.
		DefaultOn: true,
		order:     87,
		apply:     &setIdleKeepers,
	})
}
