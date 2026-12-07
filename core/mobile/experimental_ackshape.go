package mobile

// 确认包整形 (DESIGN19 anti-classification, the inner ACK stream; core/internal/ackthin Holder): during downloads the
// device's pure TCP ACKs of a busy flow wait at most ackShapeHold for a successor, which replaces them (at most
// ackShapeMaxMerge folded into one), so the uplink carries fewer, less regular small packets and the up/down packet
// ratio moves toward a browser's HTTP/3. Duplicate ACKs, data and the first ACK after a quiet spell are never held.
//
// Default on in 标准模式 on Cuven Solomon (WireGuard) carriers; off in 高安全模式 and 智能模式 until measured. The
// 实验性功能 row is an opt-out ("ack-shape-off"), because ExperimentalSet turns every unchosen switch off at each
// start; the engine reads it at each start.

import (
	"errors"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/internal/ackthin"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

const experimentACKShapeOff = "ack-shape-off"

// Tunables, fixed until the final measurement sets them.
var (
	ackShapeHold     = ackthin.DefaultHold
	ackShapeMaxMerge = ackthin.DefaultMaxMerge
)

// ackShapeOff is the opt-out, process-wide and in memory only.
var ackShapeOff atomic.Bool

var setACKShapeOff = ackShapeOff.Store

// newACKShape returns the session's ACK holder, or nil when the feature is off for this start: the opt-out is set,
// the carrier is Hysteria 2, or the mode is not 标准 (high security rejects plain DNS; 智能模式 is the last
// ExperimentalSet's condition).
func (e *Engine) newACKShape(live *session, carrier string, policy packetPolicy) *ackthin.Holder {
	if ackShapeOff.Load() || carrier == carrierHY2 || policy.blockPlainDNS || experimentsSmart.Load() {
		return nil
	}
	return ackthin.NewHolder(ackShapeHold, ackShapeMaxMerge, func(packet []byte) error {
		if err := live.tunnel.WritePacket(packet); err != nil {
			return err
		}
		e.payload.addSent(1, int64(len(packet)))
		return nil
	})
}

// ackShapeSkippable is the write error the send loop skips: one invalid packet does not stop the batch.
func ackShapeSkippable(err error) bool { return errors.Is(err, tunnel.ErrInvalidPacket) }

func init() {
	registerExperiment(experiment{
		ID:     experimentACKShapeOff,
		Title:  "关闭确认包整形",
		Detail: "下载时不再合并纯 TCP 确认包",
		Info: "默认在标准模式下，下载时把同一连接的纯 TCP 确认包最多等待 2 毫秒、最多 4 个合并为一个，使上行的小包更少、更不规律。" +
			"重复确认包、数据包和连接空闲后的第一个确认包从不等待。打开本项恢复逐个发送。效果未经实地测量。下次连接时生效。",
		Memory:     "只在内存中保留最近 32 条连接的地址、端口和最后一个确认包，连接空闲后覆盖。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      42,
		apply:      &setACKShapeOff,
	})
}
