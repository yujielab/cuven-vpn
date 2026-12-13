package cuventransport

import (
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/shaping/profile"
)

// The relay's goodput switches change its listener's QUIC configuration only when named, and only for a relay
// that serves Rome.
func TestRomeGoodputSwitches(t *testing.T) {
	t.Cleanup(func() { exp.Set(""); quic.SetMaxReceivePacketSize(0) })
	exp.Set("pmtu1500,ackdec")
	if c := https3QUICConfig(RelayConfig{}, HTTPS3Options{}); c.MaxPacketSize != 0 || c.FastPMTUD || c.AckDecimation {
		t.Fatal("switches applied to a relay without Rome")
	}
	exp.Set("builtin=off")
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

// nofullpad removes the relay's FullPad policy and keeps the policy it wraps; without it the listener pads.
func TestRomeGoodputNoFullPad(t *testing.T) {
	t.Cleanup(func() { exp.Set(""); profile.SetRelayWire(true); quic.SetMaxReceivePacketSize(0) })
	rome := HTTPS3Options{Rome: &RomeServer{}}
	if _, ok := https3QUICConfig(RelayConfig{}, rome).PacketSizePolicy.(*FullPadPolicy); !ok {
		t.Fatal("no FullPad by default")
	}
	// Every switch of the final row at once: nofullpad still holds where the policy is built.
	exp.Set("nofullpad,pmtu1500,ackdec,cc-resume,udpfec,pipeline,early-flows,recover-keep,recover-probe," +
		"recover-probe-relay,cc-rttconfirm,cc-lt-probe=64,cc-lt-police,losstol,low-queue")
	keep, ok := https3QUICConfig(RelayConfig{}, rome).PacketSizePolicy.(romeBulkKeep)
	if !ok {
		t.Fatalf("policy %T with nofullpad", https3QUICConfig(RelayConfig{}, rome).PacketSizePolicy)
	}
	if got := keep.PacketSize(1280, 1472, false); got != 1280 {
		t.Fatalf("a 1280-byte packet became %d", got)
	}
	if _, ok := keep.Inner.(*profile.WirePolicy); !ok {
		t.Fatalf("small packets go to %T, want the profile's wire policy", keep.Inner)
	}
	if _, ok := https3QUICConfig(RelayConfig{}, HTTPS3Options{}).PacketSizePolicy.(*FullPadPolicy); !ok {
		t.Fatal("nofullpad changed a relay without Rome")
	}
	if got := (romeBulkKeep{profileStub{}}).PacketSize(200, 1472, false); got != 201 {
		t.Fatalf("a small packet skipped the wire policy: %d", got)
	}
	profile.SetRelayWire(false)
	if p := https3QUICConfig(RelayConfig{}, rome).PacketSizePolicy; p != nil {
		t.Fatalf("policy %T without the wire policy", p)
	}
}

type profileStub struct{}

func (profileStub) PacketSize(size, _ int, _ bool) int { return size + 1 }
