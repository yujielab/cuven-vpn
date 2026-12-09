package mobile

import "github.com/yujielab/cuven-vpn/core/internal/cc/solcc"

// 低排队拥塞控制 (Solomon CC session, owner target 12/9: working latency under a bloated upload): the HTTPS/3
// carrier's upload sender (BBRv1 and the loss-tolerant BBRv1 of TCP 加速) drains the queue its PROBE_BW probe built
// once per gain cycle, and skips PROBE_RTT while it sees the path's queue empty (core/internal/cc/solcc: drain and
// confirm). Upload only: the relay's download follows the relay's own switch (CUVEN_R18_SOLCC). From the next
// connection.

const experimentCCDrain = "cc-drain"

// setCCDrain is the switch: solcc's options for carrier connections made afterwards (off hands them back to the
// environment, which the app leaves empty).
var setCCDrain = func(on bool) {
	if on {
		solcc.Set(&solcc.Options{Drain: true, Confirm: true})
		return
	}
	solcc.Set(nil)
}

func init() {
	registerExperiment(experiment{
		ID:     experimentCCDrain,
		Title:  "低排队拥塞控制",
		Detail: "上传时及时清空自己造成的排队，降低满载时的延迟",
		Info: "只影响 HTTP/3 通道的上传：每个探测周期把多发造成的排队清空，线路空闲时跳过定期的往返时间测量。" +
			"在模拟中，缓冲很深的线路满载上传时，同一线路上其他连接的延迟明显降低，速度不变；代价是和其他（CUBIC）连接共用浅缓冲时让出更多带宽。" +
			"只在模拟中测过，尚未经过实地测试。下次连接时生效。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      52,
		apply:      &setCCDrain,
	})
}
