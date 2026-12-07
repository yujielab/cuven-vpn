package mobile

// TCP 加速 (TCP-TERM, DECISIONS #7; hs's client wg/tcpterm.go, edge's relay -tcp-termination): in 标准模式 on the
// HTTPS/3 carrier, the device's new TCP connections are terminated in the tunnel extension and carried as CONNECT
// streams to the relay, which dials the destination itself; the inner TCP no longer runs over the lossy path. The
// relay grants trm only with -tcp-termination (on by default for new installations); without the grant nothing
// changes. In 标准模式 it is on by default (tcpTermDefaultOn) unless 关闭 TCP 加速 is on. A refused stream
// (503) falls back to WireGuard; the egress policy (403) and an unreachable destination (502) reset the connection.

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const experimentTCPTerm = "tcp-term"

// experimentTCPTermOff is the opt-out row while tcpTermDefaultOn holds: on, TCP 加速 stays off in 标准模式 too.
const experimentTCPTermOff = "tcp-term-off"

// tcpTermDefaultOn (r17 TRM default, DECISIONS #7) makes TCP 加速 the 标准模式 default: on HTTPS/3, outside 高安全模式
// and 智能模式, the engine asks the relay for trm unless the user turned 关闭 TCP 加速 on. false restores the opt-in
// row as the only way on. The final measurement sets the shipped value.
var tcpTermDefaultOn = true

// The row's honest claims, pinned by TestTCPTermClaims.
const (
	// The relay terminates each TCP connection: it holds the destination, port and the byte stream in its memory
	// (TLS inside stays end to end); the destination sees the relay's TCP. That is DECISIONS #7's privacy cost.
	tcpTermSees  = "服务器终止设备的 TCP 连接并自己连接目标：它在自己的内存中能看到每条 TCP 连接的目标地址、端口和传输的字节（HTTPS 的内容仍是端到端加密的），网站看到的是服务器发起的 TCP 连接。"
	tcpTermRelay = "需要服务器开启 -tcp-termination（一键部署的新服务器默认开启），否则和现在一样。"
	// Upload: the client's loss-tolerant outer controller (BBRv3 where it installs, else BBRv1); download: the relay
	// moves a trm session's downlink to BBRv1 (BBRv3 with -bbr3-experimental).
	tcpTermLoss = "有丢包时两个方向都使用能容忍丢包的拥塞控制。"
	// shape's official arm, dev 5a356769 (418ca892), n=10, 80 ms, mean vs WireGuard-1280: 1 % down 18.93 vs 1.14, up
	// 18.21 vs 1.21; 3 % down 18.88 vs 0.61, up 14.83 vs 0.61 Mbit/s; no 95 % CI overlaps.
	// Upload with the shipped BBRv1 (ae4c9204, n=10): 1 % 18.89, 3 % 19.08 Mbit/s (BBRv3 had 18.22 / 14.35).
	tcpTermMeasured = "实验室 80 ms 往返时延、10 次测量：1 % 丢包时下载、上传都约 19 Mbit/s，WireGuard 约 1.1–1.2 Mbit/s；3 % 丢包时下载、上传都约 19 Mbit/s，WireGuard 约 0.6 Mbit/s。尚未经过实地测试。"
	tcpTermScope    = "只影响新建的 TCP 连接；UDP（包括 QUIC）仍经 WireGuard。服务器暂时不能代连时，连接照常经 WireGuard 发送。通道重连或切换时，所有代连中的 TCP 连接都会被重置（经 WireGuard 的连接不受影响）。"
	tcpTermMemory   = "不写入存储：代连中的 TCP 连接（目标地址和端口）只在隧道扩展的内存中，连接结束后约 2 分钟删除；服务器也只在内存中处理它们。"
)

// tcpTermination is the switch, process-wide and in memory only, read at each Cuven Solomon start (engine.go).
var tcpTermination atomic.Bool

// tcpTermOptOut is the 关闭 TCP 加速 row's switch, in memory only.
var tcpTermOptOut atomic.Bool

// tcpTermWanted is the effective switch: the opt-in row, or the 标准模式 default unless opted out.
func tcpTermWanted() bool {
	return tcpTermination.Load() || (tcpTermDefaultOn && !tcpTermOptOut.Load())
}

// experimentsSmart is whether the last ExperimentalSet's conditions held 智能模式: the engine has no other view of
// the mode, and tcpTermConfig checks it as well as the row's exclusion (defence in depth).
var experimentsSmart atomic.Bool

// tcpTermConfig is a Cuven Solomon start's Config.TCPTermination and Config.Mode: on, in 标准模式, only with the switch
// on, on the HTTPS/3 carrier and never in 高安全模式 or 智能模式 (ExperimentalSet keeps the switch off there too;
// this is the engine's own check). Off, the mode is left unset, so the tunnel behaves as before.
func tcpTermConfig(https3, highSecurity bool) (bool, wg.Mode) {
	if !https3 || highSecurity || experimentsSmart.Load() || !tcpTermWanted() {
		return false, wg.ModeUnset
	}
	return true, wg.ModeStandard
}

// setTCPTermination is the row's seam.
var setTCPTermination = func(on bool) { tcpTermination.Store(on) }

// setTCPTermOptOut is the opt-out row's seam.
var setTCPTermOptOut = func(on bool) { tcpTermOptOut.Store(on) }

func init() {
	registerExperiment(experiment{
		ID:     experimentTCPTerm,
		Title:  "TCP 加速",
		Detail: "由服务器代为建立 TCP 连接，丢包时速度更稳",
		Info: tcpTermSees + tcpTermRelay + tcpTermLoss + tcpTermMeasured + tcpTermScope +
			"只用于 HTTP/3 通道。下次连接时生效。",
		Memory:   tcpTermMemory,
		Section:  experimentSectionConnection,
		Requires: []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes: []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:   "高安全模式和智能模式下不可用",
		RelayBit: int(cuventransport.NegTrm),
		// Never a 对比测试 arm: an arm must never weaken privacy, and this lets the relay see each TCP connection's
		// destination and bytes, so only the user's own switch turns it on (R1 MINOR).
		Comparable: false,
		order:      95,
		apply:      &setTCPTermination,
	})
	if !tcpTermDefaultOn {
		return
	}
	registerExperiment(experiment{
		ID:     experimentTCPTermOff,
		Title:  "关闭 TCP 加速",
		Detail: "标准模式默认开启 TCP 加速；打开此项改回全部经 WireGuard",
		Info: "标准模式下 TCP 加速默认开启。" + tcpTermSees + tcpTermRelay + tcpTermScope +
			"打开此项后，TCP 连接和现在的其他模式一样全部经 WireGuard，服务器不再代连。下次连接时生效。",
		Memory:     "只保存这个开关本身。",
		Section:    experimentSectionPrivacy,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:     "高安全模式和智能模式下 TCP 加速本来就不使用",
		RelayBit:   experimentNoRelayBit,
		Comparable: false,
		order:      96,
		apply:      &setTCPTermOptOut,
	})
}
