package mobile

// 快速恢复连接 (hs track, DESIGN19; QUIC 0-RTT on the HTTPS/3 carrier): reconnecting to the same server, the client
// sends its connect request before the handshake completes. The relay accepts it only with -early-data (实验性, off),
// once, and not after a restart; a replayed request opens no session. Tickets and the relay's settings live only in
// memory, so the first connect after the extension restarts is a normal one. With QUIC 握手伪装 on it has no effect:
// the persona's TLS stack never sends 0-RTT.

import "github.com/yujielab/cuven-vpn/core/wg"

const experimentFastResume = "fast-resume"

// The row's honest claims, pinned by TestFastResumeClaims. The tickets live in the profile's session caches for the
// life of the tunnel extension's process (profileCaches), as does the relay's remembered SETTINGS: disconnecting
// clears nothing. Only the connect request and the probe are early data (no datagram), so no user data is sent
// without forward secrecy.
const (
	fastResumeMemory         = "恢复凭据只在内存里，不写入存储；隧道扩展进程结束时清除（断开连接不会立即清除）。"
	fastResumeRestart        = "隧道扩展重新启动后的第一次连接仍是普通连接。"
	fastResumeForwardSecrecy = "握手完成前发出的连接请求没有前向保密（不含网页或应用数据）。"
)

// setFastResume is the switch, process-wide and in memory only, read at each HTTPS/3 dial. It stays nil, and the row
// unlisted, until hs's engine option lands (claude/r16-hs dcb11cb); then: func init() { setFastResume = wg.SetFastResume }.
var setFastResume func(on bool)

func init() { setFastResume = wg.SetFastResume }

func init() {
	registerExperiment(experiment{
		ID:     experimentFastResume,
		Title:  "快速恢复连接",
		Detail: "再次连接同一服务器时，在握手完成前就发送连接请求",
		Info: "再次连接同一服务器时，在握手完成前就发送连接请求，节省一次往返。服务器只接受一次、并在重启后失效；" +
			"被重放的请求不会建立会话。需要服务器开启 -early-data（实验性，默认关闭），否则和现在一样。" +
			"开启 QUIC 握手伪装时不生效。" + fastResumeForwardSecrecy + fastResumeRestart + "效果尚未测量。下次连接时生效。",
		Memory:     fastResumeMemory,
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:     "高安全模式和智能模式下不可用",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      90,
		apply:      &setFastResume,
	})
}
