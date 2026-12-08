package wg

import (
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/profile"
)

// DESIGN19 R17, the client half (cuventransport.FullPadPolicy): the HTTP/3 carrier's quic-go pads each ack-eliciting
// 1-RTT packet within FullPadReach of the path's current maximum up to it, so full-size tunnel packets upstream sit
// in real H3's full-size class. Default on in 标准; SetFullPadAllModes extends it to 智能 and 高安全 (off by default
// until the final measurement). The relay pads downstream on its own (cuven-wg-relay -fullpad).

var (
	fullPad         atomic.Bool // the switch (default on)
	fullPadAllModes atomic.Bool // also outside 标准 (default off)
	fullPadStandard atomic.Bool // the tunnel's effective mode is 标准 (Config.Mode, Tunnel.SetMode)
)

func init() { fullPad.Store(true) }

// SetFullPad turns full-size packet padding on or off; it applies at once to live HTTP/3 carriers.
func SetFullPad(on bool) { fullPad.Store(on) }

// FullPad reports the switch.
func FullPad() bool { return fullPad.Load() }

// SetFullPadAllModes lets full-size padding run in every mode, not only 标准.
func SetFullPadAllModes(on bool) { fullPadAllModes.Store(on) }

// setFullPadMode records the tunnel's mode for the 标准 gate.
func setFullPadMode(m Mode) { fullPadStandard.Store(m == ModeStandard) }

// fullPadActive is the policy's per-packet gate.
func fullPadActive() bool {
	return fullPad.Load() && (fullPadStandard.Load() || fullPadAllModes.Load())
}

// carrierPacketPolicy is the HTTP/3 carrier's quic PacketSizePolicy: near-full packets go to the path's maximum here;
// every other packet goes to wire shaping (if on: shaping/profile.WirePolicy, which replaced cuventransport.WirePolicy).
func carrierPacketPolicy() quic.PacketSizePolicy {
	var inner interface {
		PacketSize(size, max int, ackOnly bool) int
	}
	if WireShaping() {
		inner = profile.NewWirePolicy(profile.Active(), true, 0) // shape's profile sizes for every other packet
	}
	if cuventransport.LeanWire() { // solomon-goodput's lean wire (cuventransport/leanwire.go), off by default
		return &cuventransport.LeanBulkPolicy{Inner: inner, Active: fullPadActive}
	}
	return cuventransport.NewFullPadPolicy(inner, fullPadActive)
}
