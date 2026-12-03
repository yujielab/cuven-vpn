package mobile

// 隧道拥塞控制 (DESIGN17 E7, REGISTRY slot 15 `tunnel-cc`): one picker for the outer congestion controller of the
// HTTPS/3 carrier. The extension reads the choice from ExperimentalSet's result and hands it to the engine as a start
// parameter (decide's Engine.SetTunnelCC: 0 NewReno, 1 断路器, 2 BBRv3, 3 自动). The TCP carrier rides the kernel's
// controller and raw UDP has none, so the picker needs HTTPS/3; 高安全模式 always keeps NewReno (E4).

const (
	experimentTunnelCC        = "tunnel-cc"
	experimentTunnelCCBreaker = experimentTunnelCC + "-breaker"
	experimentTunnelCCBBR3    = experimentTunnelCC + "-bbr3"
	experimentTunnelCCAuto    = experimentTunnelCC + "-auto"
)

// tunnelCCInEngine says the engine applies the choice. Engine.SetTunnelCC is in (decide), but until hs's upload side
// (patch 19, SetUplinkCC) and the tunnel's TunnelCC report land, only the downlink request moves and the stats read
// unknown, so the ⓘ's upload sentence would be false: the picker stays unlisted until then (handoff/decide.md E7).
var tunnelCCInEngine = false

func init() {
	registerExperiment(experiment{
		ID:     experimentTunnelCC,
		Title:  "隧道拥塞控制",
		Detail: "HTTP/3 通道外层的拥塞控制算法",
		Info: "只用于 HTTP/3 通道：TCP 通道使用系统的算法，UDP 通道没有外层拥塞控制。\n" +
			"断路器：VPN 内的数据不再受外层拥塞窗口限制，但仍匀速发送；丢包持续过多时暂停这种发送，反复发生则在本次连接中停用。" +
			"两个方向都需要服务器启用，否则保持 NewReno。\n" +
			"BBRv3：iPhone 经 HTTP/3 通道发往服务器的数据改用自研 BBRv3。丢包时可能更稳定，在干净的线路上可能更慢，丢包很多时可能不如旧版 BBR。" +
			"下载方向只在服务器启用后才改变，否则使用服务器的默认算法。" +
			"目前尚未通过实验室测试（丢包时不会减速，对同一网络中的其他流量不公平），在通过之前两个方向都仍使用 NewReno。\n" +
			"自动：按这个网络最近测得的丢包和延迟为每个连接选择；受到限速时立即改用 NewReno，其他情况下每个网络最多 10 分钟改变一次。\n" +
			"都尚未经过实地测试。监控页显示实际使用的算法。下次连接时生效。",
		Memory:     "选择「自动」时，只在内存中按网络保留最近几个统计窗口的丢包和延迟判断，不写入存储；其他选项不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity},
		Locked:     "高安全模式下不可用：始终使用默认算法。",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		Choices: []experimentChoice{
			{ID: "", Title: "NewReno（默认）"},
			{ID: experimentTunnelCCBreaker, Title: "断路器（实验性）"},
			{ID: experimentTunnelCCBBR3, Title: "BBRv3（实验性）"},
			{ID: experimentTunnelCCAuto, Title: "自动（实验性）"},
		},
		order:  50,
		engine: &tunnelCCInEngine,
	})
}
