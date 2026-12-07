package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 公平排队 (shield, FQ-TUNNEL U, docs/roadmap/FQ-TUNNEL.md): upstream packets wait per inner connection in front of
// encryption, so a large upload does not delay a game, a call or a page load. Cuven Solomon only; from the next
// connection. Listed off until the latency-under-load cell shows the win.

const experimentFairQueue = "fairqueue"

var setFairQueue func(on bool) = wg.EnableFairQueue

func init() {
	registerExperiment(experiment{
		ID:     experimentFairQueue,
		Title:  "公平排队",
		Detail: "上传时按连接轮流发送，大文件上传时游戏和通话延迟更低",
		Info: "上传的数据包在加密前按连接分别排队并轮流发送，新连接的包优先，每个连接各自控制排队延迟，" +
			"因此大文件上传时其他连接不必排在它后面。只改变加密前各连接之间的顺序，线上的包大小和时序不变。" +
			"只影响上传；下载方向需要服务器支持，尚未提供。效果尚未在实际网络中验证。下次连接时生效。",
		Memory:     "不保留任何数据：只在发送前按连接暂存待发的数据包，连接的分组用每次随机的密钥计算，不写入也不发送。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      55,
		apply:      &setFairQueue,
	})
}
