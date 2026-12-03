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

// tunnelCCInEngine says the engine takes the choice (Engine.SetTunnelCC, decide). Until it does the picker is not
// listed, so the page never offers a choice that changes nothing; decide sets it in the commit that adds the API.
var tunnelCCInEngine = false

func init() {
	registerExperiment(experiment{
		ID:     experimentTunnelCC,
		Title:  "隧道拥塞控制",
		Detail: "HTTP/3 通道外层的拥塞控制算法",
		Info: "只用于 HTTP/3 通道：TCP 通道使用系统的算法，UDP 通道没有外层拥塞控制。\n" +
			"断路器：VPN 内的数据不再受外层拥塞窗口限制，仍按测得的送达速率匀速发送；丢包持续超过 10% 时停用这种发送。\n" +
			"BBRv3：iPhone 经 HTTP/3 通道发往服务器的数据改用自研 BBRv3。丢包时可能更稳定，在干净的线路上可能更慢，丢包很多时可能不如旧版 BBR。\n" +
			"自动：按这个网络最近测得的丢包和延迟为每个连接选择；受到限速时使用 NewReno，每个网络最多 10 分钟改变一次。\n" +
			"上传方向在本机生效；下载方向只在服务器启用后才改变，否则保持 NewReno。都尚未经过实地测试。下次连接时生效。",
		Memory:     "选择「自动」时，只在内存中按网络保留最近几个统计窗口的丢包和延迟判断，断开即清除；其他选项不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity},
		Locked:     "高安全模式下不可用：始终使用默认的 NewReno。",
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
