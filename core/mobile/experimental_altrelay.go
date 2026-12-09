package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// 备用服务器地址 (the IP-block cell; core/wg alternates.go): a Solomon profile's alternate relay endpoints
// (SetAlternateEndpoints, the code's "ha" field) are raced only when the primary address gets no answer on any
// carrier, at most once every 10 s, and the session moves to the first that answers with its inner addresses kept.
// Off by default; from the next connection.

const experimentAltRelay = "alt-relay"

var setAltRelay func(on bool) = wg.EnableAlternateRelays

func init() {
	registerExperiment(experiment{
		ID:     experimentAltRelay,
		Title:  "备用服务器地址",
		Detail: "服务器地址被封锁时换到配置里的备用地址",
		Info: "配置码带有备用服务器地址（同一服务器的第二个 IP，或共享密钥的第二台服务器）时，" +
			"如果主地址在所有通道上都没有回应，就同时尝试备用地址，并把连接移过去；隧道内的地址不变。" +
			"只有主地址没有回应时才尝试备用地址，每 10 秒最多一次。备用地址正常工作时不会换回主地址；它也失效时，下次重连先试主地址。" +
			"在模拟器里，主地址被封锁后约 3 秒恢复（同时开启“封锁快速切换”约 2.4 秒）。代价：被封锁时多一次到备用地址的连接。下次连接时生效。",
		Memory:     "不保留任何数据：备用地址来自配置，只在内存里记录上次尝试的时间。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      91,
		apply:      &setAltRelay,
	})
}
