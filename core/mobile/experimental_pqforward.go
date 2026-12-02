package mobile

import "sync/atomic"

// 后量子前向安全 (wire track, DESIGN15 I12a and I12b, handoff docs/roadmap/handoff/wire.md): one switch sets both
// wg.Config.RawUDPPostQuantum (raw UDP: the envelope key exchange) and wg.Config.PQPresharedKeyRotation (HTTPS: the
// WireGuard pre-shared key rotated with ML-KEM-768 before the first handshake and every 2 h). Traffic waits for the
// exchange; a relay without support fails the connection (wg.ErrPostQuantumUnavailable, shown as
// 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」). It fails closed, so it is never an 对比测试 arm
// (ROADMAP16 decision 20: only this switch fails closed; 后量子加密 never does).

const experimentPQForward = "pq-forward"

// postQuantumForward is what the engine reads at StartWireGuard for both fields once the wire and engine hooks merge;
// setPostQuantumForward stays nil, and the row unlisted, until then:
// func init() { setPostQuantumForward = postQuantumForward.Store }.
var (
	postQuantumForward    atomic.Bool
	setPostQuantumForward func(on bool)
)

func init() {
	registerExperiment(experiment{
		ID:     experimentPQForward,
		Title:  "后量子前向安全",
		Detail: "定期用 ML-KEM-768 更换密钥；完成前不放行流量",
		Info: "每次连接和每两小时为 WireGuard 更换一次预共享密钥（标准 ML-KEM-768）。开启后，在完成更换之前不放行流量。需要服务器支持。" +
			"它防的是日后拿到二维码、钥匙串或服务器密钥的记录者，不防已经持有这些密钥的主动攻击者。",
		Memory:      "更换出的密钥只在内存里，断开即清除。",
		Section:     experimentSectionConnection,
		Requires:    []string{experimentNeedsCuven},
		RelayBit:    4, // pqr: the HTTPS half (I12b); the raw UDP half runs on the PQInit/PQAck envelopes
		FailsClosed: true,
		order:       40,
		apply:       &setPostQuantumForward,
	})
}
