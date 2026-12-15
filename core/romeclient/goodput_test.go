package romeclient

import (
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The goodput switches change carrier Q's QUIC configuration only when named.
func TestGoodputSwitches(t *testing.T) {
	t.Cleanup(func() { exp.Set(""); quic.SetMaxReceivePacketSize(0) })
	exp.Set("builtin=off")
	var off quic.Config
	applyGoodputSwitches(&off)
	if off.MaxPacketSize != 0 || off.FastPMTUD || off.AckDecimation {
		t.Fatalf("switches off changed the config: %+v", off)
	}
	exp.Set("pmtu1500,ackdec")
	var on quic.Config
	applyGoodputSwitches(&on)
	if on.MaxPacketSize != 1472 || !on.FastPMTUD || !on.AckDecimation {
		t.Fatalf("switches on: MaxPacketSize %d, FastPMTUD %v, AckDecimation %v", on.MaxPacketSize, on.FastPMTUD, on.AckDecimation)
	}
}
