package mobile

import "github.com/yujielab/cuven-vpn/core/tunnel"

// 连接端口立即复用 (the 68 s page stall, latency track 0e4b288): the packet netstack keeps no TIME_WAIT, so a device
// connection from an address and port it used a moment before, to the same destination, is answered at once instead
// of being dropped for gVisor's 60 s. On by default (a bug fix, lead 2026-12-09); "no-no-timewait" turns it off for
// one release. tunnel.SetNoTimeWait has the safety argument.

const experimentNoTimeWait = "no-timewait"

// setNoTimeWait is the switch, read by netstacks opened afterwards.
var setNoTimeWait func(on bool) = tunnel.SetNoTimeWait

func init() {
	registerExperiment(experiment{
		ID:     experimentNoTimeWait,
		Title:  "连接端口立即复用",
		Detail: "修复偶发的网页加载卡住约 60 秒",
		Info: "目标先关闭连接后，设备若立刻从同一端口再次连接同一目标，关闭此项时会被丢弃约 60 秒（网页偶尔卡住约一分钟）。" +
			"默认开启：隧道内部的连接状态在关闭后立即释放，新连接立刻得到应答。隧道与设备之间不会乱序，所以不会混入旧连接的数据。" +
			"只在测试中验证过，尚未经过实地测试。下次连接时生效。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		DefaultOn:  true,
		order:      96,
		apply:      &setNoTimeWait,
	})
}
