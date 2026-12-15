package mobile

import (
	"time"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// 断网快速恢复 (Solomon reconnect track; core/wg outage_recover.go, quic-go patch 37): the HTTPS/3 carrier keeps
// probing a silent path every 200 ms for at most 15 s instead of quic-go's doubling interval, and answers the first
// packet heard after an outage with a probe at once. The relay's side is cuven-wg-relay -quic-probe-ceiling. Off by
// default; from the next connection.

const experimentOutageRecover = "outage-recover"

// setOutageRecover is the switch: the probe ceiling of HTTPS/3 carriers dialled afterwards.
var setOutageRecover func(on bool) = func(on bool) {
	var d time.Duration
	if on {
		d = wg.QUICProbeCeilingDefault
	}
	wg.SetQUICProbeCeiling(d)
}

func init() {
	registerExperiment(experiment{
		ID:     experimentOutageRecover,
		Title:  "断网快速恢复",
		Detail: "网络中断恢复后约一个往返时间内继续传输",
		Info: "网络中断期间，HTTP/3 通道每 200 毫秒探测一次（最多 15 秒），而不是按 QUIC 默认的方式把间隔一再加倍；" +
			"网络一恢复，收到服务器的第一个包就立即探测。服务器也开启时（-quic-probe-ceiling），在模拟器里 10 秒断网后约一个往返时间就能继续。" +
			"代价：断网期间每秒多发约 5 个小包，持续最多 15 秒，识别系统可能看出这种固定间隔。只在模拟器里测过。下次连接时生效。",
		Memory:     "不保留任何数据：只改变探测包的发送间隔。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      86,
		apply:      &setOutageRecover,
	})
}
