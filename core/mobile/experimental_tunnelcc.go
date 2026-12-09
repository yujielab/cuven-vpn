package mobile

// 隧道拥塞控制 (DESIGN17 E7, REGISTRY slot 15 `tunnel-cc`): one picker for the outer congestion controller of the
// HTTPS/3 carrier. The extension reads the choice from ExperimentalSet's result and hands it to the engine as a start
// parameter (decide's Engine.SetTunnelCC: 0 NewReno, 1 断路器, 2 BBRv3, 3 自动). The TCP carrier rides the kernel's
// controller and raw UDP has none, so the picker needs HTTPS/3; 高安全模式 always keeps NewReno (E4).
//
// The first choice (no id) is the engine's default, 自动 (defaultTunnelCC, the Solomon push): the extension calls
// SetTunnelCC only when another choice is on. There is no separate 自动 choice, so a configuration that saved
// "tunnel-cc-auto" (experimentTunnelCCAuto, kept so the id is never reused) is ignored and gets the same default.

import (
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
	"github.com/yujielab/cuven-vpn/core/wg"
)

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

// tunnelCCBreakerOffered: some relay grants tcc (断路器's download and the client's upload bypass). No relay does
// yet (cuven-wg-relay's breakerAvailable is false), so 断路器 runs NewReno; set it in the commit that enables it.
const tunnelCCBreakerOffered = false

// tunnelCCBBR3Installs: this build's client can install BBRv3 on its upload (wg's newBBR3 set). It cannot yet;
// GatePassed alone changes nothing on the client (flags_cc.go says the same of the relay). Set it in that commit.
const tunnelCCBBR3Installs = false

// What 对比测试 may arm: a choice only while it can run something other than NewReno (DESIGN17 E3: the picker stays
// listed, but an arm that runs today's behaviour would report "no difference" as a result). 自动 runs something
// else through its lossy-long pick (ccLossyLong; BBRv1 always installs) and its download controller (NEG bb1).
var (
	// BBRv3 installs once its gate passed or, under the Solomon push (pushAutoCC), experimentally on both ends.
	tunnelCCBBR3Armable    = (bbr3.GatePassed && tunnelCCBBR3Installs) || pushAutoCC
	tunnelCCBreakerArmable = tunnelCCBreakerOffered
	tunnelCCAutoArmable    = (ccLossyLong() == tunnelCCBreaker && tunnelCCBreakerArmable) ||
		(ccLossyLong() == tunnelCCBBR3 && tunnelCCBBR3Armable) || ccLossyLong() == tunnelCCBBR1 ||
		ccLossyLong() == int64(wg.TunnelCCLossTol) // installs like BBRv1 (r17)
)

// The ⓘ's sentences for 断路器 and 自动 while they run NewReno (pinned by TestTunnelCCListedAndHonest). A gate that
// opens takes its sentence out (tunnelCCInfo), and the test then asks for the new one.
const (
	tunnelCCBreakerNotOffered = "断路器：需要服务器支持，目前的服务器尚不提供，选择后按 NewReno 运行。"
	tunnelCCAutoAsNewReno     = "自动：在丢包多、延迟高的网络上改用断路器；它目前按 NewReno 运行，所以暂时与 NewReno 相同。"
)

// tunnelCCInfo is the ⓘ: what each choice does, and what it runs today.
func tunnelCCInfo() string {
	breaker := "断路器：VPN 内的数据不再受外层拥塞窗口限制，但仍匀速发送；丢包持续过多时暂停这种发送，反复发生则在本次连接中停用。需要服务器支持。"
	if !tunnelCCBreakerArmable {
		breaker = tunnelCCBreakerNotOffered
	}
	bbr := "BBRv3：上传用 BBRv3（尚未通过实验室门槛，按实验性启用），下载请服务器也用 BBRv3，服务器不支持时保持默认。"
	if !tunnelCCBBR3Armable {
		bbr = tunnelCCBBR3Gated
	}
	auto := "自动（默认）：按这个网络最近测得的丢包和延迟为每个连接选择：受到限速时用 NewReno；丢包多或线路本身的往返延迟在 80 毫秒以上时上传用能容忍丢包的 BBRv1（按测得的随机丢包多发相应的数据，最多 25%），下载用 BBRv1；其他情况上传用 BBRv3，下载请服务器用 BBRv1。上传随时切换，下载从下次连接起生效；每个网络最多 10 分钟改变一次。"
	if !tunnelCCAutoArmable {
		auto = tunnelCCAutoAsNewReno
	}
	return "只用于 HTTP/3 通道：TCP 通道使用系统的算法，UDP 通道没有外层拥塞控制。\n" + breaker + "\n" + bbr + "\n" + auto + "\n" +
		"选择断路器时下载方向保持服务器默认算法。" + tunnelCCWithTCPTerm + "都尚未经过实地测试。监控页显示实际使用的算法。下次连接时生效。"
}

// tunnelCCBBR3Gated is BBRv3's ⓘ sentence while it has not passed its gate (pinned by TestTunnelCCListedAndHonest).
// tunnelCCWithTCPTerm: a trm session uploads with the loss-tolerant controller (BBRv1 that makes up for measured
// random loss, r17) and the relay moves its downlink the same way (batch 15 review).
const tunnelCCWithTCPTerm = "开启「TCP 加速」且服务器支持时，上传和下载都改用能容忍丢包的 BBRv1（按测得的随机丢包多发相应的数据，最多 25%），不按这里的选择。"

const tunnelCCBBR3Gated = "BBRv3：BBRv3 尚未通过实验室测试，选择后暂时按 NewReno 运行；通过后才会启用。"

func init() {
	registerExperiment(experiment{
		ID:         experimentTunnelCC,
		Title:      "隧道拥塞控制",
		Detail:     "HTTP/3 通道外层的拥塞控制算法",
		Info:       tunnelCCInfo(),
		Memory:     "选择「自动」时，只在内存中按网络保留最近几个统计窗口的丢包和延迟判断，不写入存储；其他选项不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity},
		Locked:     "高安全模式下不可用：始终使用默认算法。",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		Choices: []experimentChoice{
			{ID: "", Title: "自动（默认）"},
			{ID: experimentTunnelCCBreaker, Title: "断路器（实验性）", Armable: tunnelCCBreakerArmable},
			{ID: experimentTunnelCCBBR3, Title: "BBRv3（实验性）", Armable: tunnelCCBBR3Armable},
		},
		order:  50,
		engine: &tunnelCCInEngine,
	})
}
