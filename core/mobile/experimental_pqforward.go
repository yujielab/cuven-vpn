package mobile

import "sync/atomic"

// 后量子前向安全 (wire track, DESIGN15 I12a, handoff docs/roadmap/handoff/wire.md): on raw UDP, each connection
// negotiates a new envelope key with ML-KEM-768 and X25519 before any traffic passes; a relay without support makes
// the connection fail. It fails closed, so it is never an 对比测试 arm (ROADMAP16 decision 20: only this switch
// fails closed; 后量子加密 never does). The HTTPS half (I12b, WireGuard PSK rotation) will join the same switch.

const experimentPQForward = "pq-forward"

// postQuantumForward is what the engine reads at StartWireGuard (wg.Config.RawUDPPostQuantum) once the wire and
// engine hooks merge; setPostQuantumForward stays nil, and the row unlisted, until then:
// func init() { setPostQuantumForward = postQuantumForward.Store }.
var (
	postQuantumForward    atomic.Bool
	setPostQuantumForward func(on bool)
)

func init() {
	registerExperiment(experiment{
		ID:     experimentPQForward,
		Title:  "后量子前向安全",
		Detail: "每次连接协商新的信封密钥；完成前不放行流量",
		Info: "每次连接时与服务器用标准 ML-KEM-768 和 X25519 协商新的信封密钥。开启后，在协商完成之前不放行流量；" +
			"服务器不支持时无法连接。WireGuard 本身的预共享密钥轮换（HTTPS 连接）尚在开发中。",
		Memory:      "协商出的密钥只在内存里，断开即清除。",
		Section:     experimentSectionConnection,
		Requires:    []string{experimentNeedsCuven, experimentNeedsRawUDP},
		RelayBit:    4, // pqr (core/REGISTRY.md NEG bits)
		FailsClosed: true,
		order:       40,
		apply:       &setPostQuantumForward,
	})
}
