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

// tunnelCCInEngine says the engine applies the choice: Engine.SetTunnelCC (decide), hs's upload side (patch 19,
// SetUplinkCC/UplinkCC) and decide's 自动 upload switch are in. BBRv3 is gated (bbr3.GatePassed false, newBBR3 nil):
// choosing it uploads with NewReno and Stats.TunnelCCBBR3Unavailable says so; the ⓘ says it plainly.
var tunnelCCInEngine = true

// tunnelCCBBR3Gated is BBRv3's ⓘ sentence while it has not passed its gate (pinned by TestTunnelCCListedAndHonest).
const tunnelCCBBR3Gated = "BBRv3：BBRv3 尚未通过实验室测试，选择后暂时按 NewReno 运行；通过后才会启用。"

func init() {
	registerExperiment(experiment{
		ID:     experimentTunnelCC,
		Title:  "隧道拥塞控制",
		Detail: "HTTP/3 通道外层的拥塞控制算法",
		Info: "只用于 HTTP/3 通道：TCP 通道使用系统的算法，UDP 通道没有外层拥塞控制。\n" +
			"断路器：VPN 内的数据不再受外层拥塞窗口限制，但仍匀速发送；丢包持续过多时暂停这种发送，反复发生则在本次连接中停用。" +
			"两个方向都需要服务器启用，否则保持 NewReno。\n" +
			tunnelCCBBR3Gated + "\n" +
			"自动：按这个网络最近测得的丢包和延迟为每个连接选择；受到限速时立即改用 NewReno，其他情况下每个网络最多 10 分钟改变一次。\n" +
			"目前服务器尚未提供断路器和 BBRv3，下载方向保持服务器默认算法。都尚未经过实地测试。监控页显示实际使用的算法。下次连接时生效。",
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
