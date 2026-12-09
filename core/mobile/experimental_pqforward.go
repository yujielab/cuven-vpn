package mobile

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/wg"
)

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
// exchange on raw UDP, and, in 高安全模式 and 智能模式, the rotation kept on the carrier connection so no separate
// connection shows (wg.Config.PQInCarrierOnly; DESIGN19 PRIV-1).
//
// Built in (docs/research/solomon-builtin.md), on the HTTPS/3 carrier, when the relay grants pqr:
//   - 标准 and 智能: the rotation alongside the first handshake (wg.Config.PQRotateAlongside): no round trip at
//     connect (TestPQConnectTimeCell, 25 ms each way, n=20: median 120.9 ms against 118.6 ms without rotation and
//     222.3 ms with it before the handshake), 握手合并 and the speculative first flight kept; not fail-closed.
//   - 高安全: the rotation before the first handshake, failing closed (wg.Config.PQEarlyIfGranted): the cost is that
//     round trip and 握手合并.
//   - A relay without the grant: the static key, as before (Stats says which).
//
// The legacy switch (the row, no longer in the app) still asks for the fail-closed rotation in every mode. Raw UDP's
// envelope exchange stays behind it: it was never measured as a default. The lab's kill-switch is
// CUVEN_LAB_OFF=pq.
type pqForward struct{ rotation, rawUDP, inCarrierOnly, alongside, earlyIfGranted bool }

func pqForwardConfig(https3 bool, mode solomonEffective) pqForward {
	if postQuantumForward.Load() {
		return pqForward{rotation: https3, rawUDP: !https3, inCarrierOnly: https3 && mode.pqInCarrier}
	}
	if !https3 || wg.BuiltinOff("pq") {
		return pqForward{}
	}
	if mode.high {
		return pqForward{earlyIfGranted: true, inCarrierOnly: true}
	}
	return pqForward{alongside: true, inCarrierOnly: mode.pqInCarrier}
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
