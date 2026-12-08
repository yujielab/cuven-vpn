package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 闲置时休眠 (Solomon idle session, R18 efficiency prototype carriers_hibernate.go): wg.EnableHibernation. After 45 s
// without an inner packet the tunnel closes its carrier and sends nothing, as WireGuard does without a persistent
// keepalive; the first inner packet redials and what WireGuard emitted meanwhile is delivered as the carrier comes up.
//
// Lab (loopback, in process): wake events per idle hour 486 → 0; one packet after a hibernation p50 3 ms (n=30) on
// top of the redial's round trip. The far side cannot reach an idle client while it sleeps, so it ships 实验性 and
// off. The idle rhythm becomes silence plus a new connection per burst; 高安全模式 refuses it until a classifier cell
// compares that with today's rhythm. The UDP carrier is left alone (no handshake to save).

const experimentHibernate = "idle-hibernate"

// setHibernate is the switch, read by the supervisor as the tunnel goes idle.
var setHibernate func(on bool) = wg.EnableHibernation

func init() {
	registerExperiment(experiment{
		ID:     experimentHibernate,
		Title:  "闲置时休眠",
		Detail: "隧道闲置 45 秒后断开连接、不再发送任何数据包，有新流量时立即重连",
		Info: "隧道 45 秒没有流量后关闭连接，此后完全静默，和不开保活的 WireGuard 一样不再唤醒手机无线模块；" +
			"应用再次发出数据时立即重新连接，并补发等待中的数据。实验室测得闲置时每小时唤醒次数从约 486 降到 0，" +
			"恢复后第一个数据包除重连的往返外约多等 3 毫秒。休眠期间服务器无法主动把数据推送到手机。" +
			"闲置时的流量节奏会改变，尚未测量对流量特征的影响，所以高安全模式下不使用。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		Excludes:   []string{experimentHighSecurity},
		Locked:     "高安全模式下不可用：休眠带来的流量节奏变化尚未测量。",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      88,
		apply:      &setHibernate,
	})
}
