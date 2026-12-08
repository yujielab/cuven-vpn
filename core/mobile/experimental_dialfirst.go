package mobile

// 连接前先确认目标 (DESIGN17 D17-A2b, dns track, handoff/dns.md §7): on the Cuven Rome path (a flow's CONNECT
// answered 200) and in the 例外网络 layer's direct relay, a device connect() completes only once the target accepted
// the connection. The extension reads the switch from ExperimentalSet's result, calls Engine.SetDialFirst before
// each start and sets NewBypass's "dialFirst". No transport requirement: the 例外网络 relay applies whatever the
// tunnel's transport. It only makes connect() stricter, so it applies in 高安全模式 too.

const experimentDialFirst = "dial-first"

// dialFirstInEngine: Engine.SetDialFirst is in the engine (core/mobile/dialfirst.go).
var dialFirstInEngine = true

func init() {
	registerExperiment(experiment{
		ID:     experimentDialFirst,
		Title:  "连接前先确认目标",
		Detail: "目标接受后连接才算建立，失败时立即重置",
		Info: "Cuven Rome 的连接和例外网络的直连中，只有目标接受连接后设备上的连接才算建立；" +
			"目标拒绝、不可达或无应答时都会以重置失败。" +
			"只在实验室测过，尚未经过实地测试。下次连接时生效。",
		Memory:     "不保留任何数据：等待中的连接只在内存中保留到目标应答或超时。",
		Section:    experimentSectionConnection,
		Requires:   []string{},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      70,
		engine:     &dialFirstInEngine,
	})
}
