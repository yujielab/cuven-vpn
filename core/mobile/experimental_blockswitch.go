package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 封锁快速切换 (Solomon reconnect track; core/wg outage_recover.go): when the HTTPS/3 carrier stalls, the pre-dial
// beside the confirming probe dials the same relay's TCP carrier too, and the stall floor is 500 ms instead of 1 s
// (wg.EnableFastStall), and TCP-TERM connections' sends arm the stall watchdog (wg.EnableTermWatch: without it
// shipped 标准 saw no stall for about 19 s after a UDP block in the lab). A network that starts dropping UDP then moves to TCP in about 1.2 s instead of 2.8 s (in
// process, 80 ms path). Off by default; from the next connection.

const experimentBlockSwitch = "block-switch"

var setBlockSwitch func(on bool) = func(on bool) {
	wg.EnableStallTCPLeg(on)
	wg.EnableFastStall(on)
	wg.EnableTermWatch(on)
}

func init() {
	registerExperiment(experiment{
		ID:     experimentBlockSwitch,
		Title:  "封锁快速切换",
		Detail: "UDP 被封锁时更快地换到同一服务器的 TCP 通道",
		Info: "HTTP/3 通道卡住时，在确认之前就同时预先建立到同一服务器的 TCP 通道，并把判断卡住的下限从 1 秒降到 0.5 秒。" +
			"在模拟器里（往返 80 毫秒），网络开始丢弃 UDP 后约 1.2 秒恢复，原来约 2.8 秒。" +
			"代价：每次卡住多建立一条 TCP 连接（同一网络每 60 秒最多一条，不用时关闭）；在抖动大的蜂窝网络上可能多出误判。下次连接时生效。",
		Memory:     "不保留任何数据：沿用现有的预先拨号和每个网络每 60 秒一次的限制。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		// Built in, every mode (docs/research/solomon-builtin.md): a faster move to the same relay's TCP carrier,
		// the same crypto (review L5).
		DefaultOn: true,
		order:     89,
		apply:     &setBlockSwitch,
	})
}
