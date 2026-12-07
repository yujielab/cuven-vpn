package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 隧道丢包修复 (shield's DESIGN19 LOSSY-1, docs/roadmap/handoff/shield-lossy1.md): on the HTTPS/3 carrier, with a
// relay that grants NEG fec (-fec), every WireGuard message goes numbered (SeqData) and repairs sized to the measured
// loss follow it; a clean path sends none. Never in 高安全 (repair datagrams change the traffic's shape, unmeasured)
// or 智能 (its own choices), enforced by Excludes. Off by default until the lab cells are in.

const experimentLossRepair = "lossrepair"

// setLossRepair is the switch: wg.EnableLossRepair, read by carriers connected afterwards.
var setLossRepair func(on bool) = wg.EnableLossRepair

func init() {
	registerExperiment(experiment{
		ID:     experimentLossRepair,
		Title:  "隧道丢包修复",
		Detail: "丢包时发送修复数据，减少重传等待",
		Info: "在 HTTP/3 连接上给每个报文编号，并按测得的丢包率发送修复数据：丢了的报文可以直接由修复数据恢复，" +
			"恢复不了的再有限重传一次。网络干净时不发修复数据。修复数据计入隧道自己的拥塞控制，不额外抢占带宽。" +
			"需要服务器开启（-fec）。实验室仿真在 1–3 % 丢包、80 ms 往返下吞吐约提高数倍，多用约 10–20 % 流量；尚未经过实地测试。" +
			"修复数据会改变流量特征，所以高安全模式和智能模式下不使用。下次连接时生效。",
		Memory:   "只在内存中保留每个连接最近的报文（至多约 0.5 MB），连接结束即释放，不写入存储。",
		Section:  experimentSectionConnection,
		Requires: []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes: []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:   "高安全模式和智能模式下不可用：修复数据带来的流量特征变化尚未测量。",
		RelayBit: 16, // fec
		order:    47,
		apply:    &setLossRepair,
	})
}
