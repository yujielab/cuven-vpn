package cuventransport

import (
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The relay's goodput switches change its listener's QUIC configuration only when named, and only for a relay
// that serves Rome.
func TestRomeGoodputSwitches(t *testing.T) {
	t.Cleanup(func() { exp.Set(""); quic.SetMaxReceivePacketSize(0) })
	exp.Set("pmtu1500,ackdec")
	if c := https3QUICConfig(RelayConfig{}, HTTPS3Options{}); c.MaxPacketSize != 0 || c.FastPMTUD || c.AckDecimation {
		t.Fatal("switches applied to a relay without Rome")
	}
	exp.Set("")
	var off quic.Config
	romeGoodputQUIC(&off)
	if off.MaxPacketSize != 0 || off.FastPMTUD || off.AckDecimation {
		t.Fatalf("switches off changed the config: %+v", off)
	}
	exp.Set("pmtu1500,ackdec")
	var on quic.Config
	romeGoodputQUIC(&on)
	if on.MaxPacketSize != 1472 || !on.FastPMTUD || !on.AckDecimation {
		t.Fatalf("switches on: %d %v %v", on.MaxPacketSize, on.FastPMTUD, on.AckDecimation)
	}
}
