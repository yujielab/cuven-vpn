package mobile

import "sync/atomic"

// 后量子前向安全 (wire track, DESIGN15 I12a and I12b, handoff docs/roadmap/handoff/wire.md): one switch sets both
// wg.Config.RawUDPPostQuantum (raw UDP: the envelope key exchange) and wg.Config.PQPresharedKeyRotation (HTTPS: the
// WireGuard pre-shared key rotated with ML-KEM-768 before the first handshake and every 2 h). Traffic waits for the
// exchange; a relay without support fails the connection (wg.ErrPostQuantumUnavailable, shown as
// 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」). It fails closed, so it is never an 对比测试 arm
// (ROADMAP16 decision 20: only this switch fails closed; 后量子加密 never does).

const experimentPQForward = "pq-forward"

// postQuantumForward is what the engine reads at StartWireGuard for both fields (engine.go, pqForwardConfig). Wired
// in the security review (SGT 12/9): the wire track's client (core/wg pq_psk.go, pq_carrier.go) and the relay's
// -pq-psk-rotation were complete and only this seam was nil, so the row was unlisted. Off by default.
var (
	postQuantumForward    atomic.Bool
	setPostQuantumForward func(on bool) = postQuantumForward.Store
)

// pqForward is a Solomon start's post-quantum configuration: the PSK rotation on HTTPS carriers, the envelope key
// exchange on raw UDP, and, in 高安全模式 and 智能模式 (highSecurity), the rotation kept on the carrier connection so no
// separate connection shows (wg.Config.PQInCarrierOnly; DESIGN19 PRIV-1). All false while the switch is off.
type pqForward struct{ rotation, rawUDP, inCarrierOnly bool }

func pqForwardConfig(https3, highSecurity bool) pqForward {
	if !postQuantumForward.Load() {
		return pqForward{}
	}
	return pqForward{rotation: https3, rawUDP: !https3, inCarrierOnly: https3 && highSecurity}
}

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
