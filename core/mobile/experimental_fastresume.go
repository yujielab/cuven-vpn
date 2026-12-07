package mobile

// 快速恢复连接 (hs track, DESIGN19; QUIC 0-RTT on the HTTPS/3 carrier): reconnecting to the same server, the client
// sends its connect request before the handshake completes. The relay accepts it only with -early-data (on by default for a new install),
// once, and not after a restart; a replayed request opens no session. Tickets and the relay's remembered settings
// are also kept in the keychain (DECISIONS.md #7, tickets.go, ios SessionTicketKeychain), so the first connect after
// the extension restarts can send 0-RTT too. With QUIC 握手伪装 on it has no effect: the persona's TLS stack never
// sends 0-RTT.

import "github.com/yujielab/cuven-vpn/core/wg"

const experimentFastResume = "fast-resume"

// The row's honest claims, pinned by TestFastResumeClaims. The tickets live in the profile's session caches
// (profileCaches) and, outside 高安全模式, in one keychain item (AfterFirstUnlockThisDeviceOnly, never synchronized,
// bound to the profile's relay, pin and key; 删除配置和密钥 removes it): ExportTickets carries the relay's remembered
// SETTINGS too (ticketKindEarly), so after an extension restart the first connect within the relay's 10 minutes
// sends 0-RTT (TestReconnectLab: Used0RTT in 6/6). The restored relay has no RTT sample, so that connect's slow
// handshake bound is the race's normal head start. Only the connect request and the probe are early data (no
// datagram), so no user data is sent without forward secrecy.
const (
	fastResumeMemory  = "恢复凭据和服务器的设置保存在本机钥匙串（只在本设备，不同步，只用于这台服务器和密钥），删除配置和密钥时删除；高安全模式下不保存。"
	fastResumeRestart = "隧道扩展重新启动后的第一次连接也能节省这次往返（时间限制相同）。"
	// TestReconnectLab (wg, advlab; n=3 on an emulated path): time to the first inner byte 298 ms cold, 216 ms with a
	// ticket after a restart, clean and 1 % loss alike.
	fastResumeMeasured       = "实验室 80 ms 往返时延下重连约快 80 毫秒（约一次往返），尚未经过实地测试。"
	fastResumeForwardSecrecy = "握手完成前发出的连接请求没有前向保密（不含网页或应用数据；WireGuard 握手消息由 WireGuard 自己加密并防重放）。"
	// A relay with -early-window (24 h by default) admits early data on a ticket up to that old with a clock-stamped
	// nonce; an older relay only within 10 minutes (earlyWindow). quic-go
	// issues one ticket per connection, at its handshake.
	fastResumeWhen = "距上次连接同一服务器开始不到 24 小时（较旧的服务器为 10 分钟；需要本机时钟与服务器相差不超过 2 分钟）时再次连接，在握手完成前就发送连接请求和 WireGuard 握手消息，节省一次往返。"
	// The relay's SETTINGS are remembered only while the switch is on (rememberSettings checks FastResume()).
	fastResumeFirst = "开启后的第一次连接只记下服务器的设置，之后的连接才节省这次往返。"
	// A seen nonce (425), a full nonce cache, a relay restart or an aged ticket: the request is redone in 1-RTT.
	fastResumeRejected = "服务器不接受时（例如服务器重启过、超过时间限制或时钟相差太大），按普通方式重新发送请求，省不了这次往返。"
	// A resumed handshake slower than its early bound (3 × the RTT last measured to this relay on this network, at least
	// 300 ms; on a network without a sample, the race's normal head start) fails with errEarlyLate after waiting the
	// bound out: the early state is forgotten and the whole race reruns cold, the ordinary way (QUIC, TCP after the head
	// start where the profile allows it), so the connect is slower than with the switch off; nothing is learned, so it
	// never makes TCP the default (hs 2235de11, Hook f97cbf8b, fe53dbfd, R3's fix).
	fastResumeSlowHandshake = "如果握手比平常慢，本次会改用普通方式重新连接，比不开启时慢一些；不会因此改成先用 TCP。"
)

// setFastResume is the switch, process-wide and in memory only, read at each HTTPS/3 dial (hs's wg.SetFastResume).
var setFastResume func(on bool)

func init() { setFastResume = wg.SetFastResume }

func init() {
	registerExperiment(experiment{
		ID:     experimentFastResume,
		Title:  "快速恢复连接",
		Detail: "再次连接同一服务器时，在握手完成前就发送连接请求",
		Info: fastResumeWhen + fastResumeFirst + "被重放的请求不会转发任何数据。" + fastResumeRejected +
			"需要服务器开启 -early-data（新安装的服务器默认开启），否则和现在一样。" + fastResumeSlowHandshake +
			"开启 QUIC 握手伪装时不生效。" + fastResumeForwardSecrecy + fastResumeRestart + fastResumeMeasured + "下次连接时生效。",
		Memory:     fastResumeMemory,
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		Excludes:   []string{experimentHighSecurity, experimentNeedsSmart},
		Locked:     "高安全模式和智能模式下不可用",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		// REL-1b, owner-approved for 标准 (the Solomon push): on by default; 高安全 and 智能 still exclude it.
		DefaultOn: true,
		order:     90,
		apply:     &setFastResume,
	})
}
