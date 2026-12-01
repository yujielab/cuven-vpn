package mobile

import (
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// flowObserver receives the start of inner flows; *wg.Tunnel implements it.
type flowObserver interface {
	FlowStarted(innerRTT time.Duration)
}

// flowDetector finds new inner TCP connections and QUIC Initials in the
// packets the engine already handles, for burst blunting. It keeps hashes,
// never addresses. All methods accept a nil receiver.
//
// Step 0 stub: unit 3 implements it; the method set is fixed.
type flowDetector struct {
	_ [0]func()
}

// newFlowDetector returns nil when level is cover.Off or observer is nil.
// measureRTT times SYN to SYN-ACK; the engine sets it for Cuven WG only.
func newFlowDetector(level cover.Level, measureRTT bool, observer flowObserver) *flowDetector {
	_, _, _ = level, measureRTT, observer
	return nil
}

// outbound inspects packets the policy allowed, before they enter the tunnel.
func (d *flowDetector) outbound(packets [][]byte) { _ = packets }

// inbound inspects one packet admitted for delivery to the device.
func (d *flowDetector) inbound(packet []byte) { _ = packet }
