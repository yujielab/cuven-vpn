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

// nofullpad removes the relay's FullPad policy and keeps the policy it wraps; without it the listener pads.
func TestRomeGoodputNoFullPad(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	rome := HTTPS3Options{Rome: &RomeServer{}}
	if _, ok := https3QUICConfig(RelayConfig{}, rome).PacketSizePolicy.(*FullPadPolicy); !ok {
		t.Fatal("no FullPad by default")
	}
	exp.Set("nofullpad")
	if p, ok := https3QUICConfig(RelayConfig{}, rome).PacketSizePolicy.(*FullPadPolicy); ok {
		t.Fatalf("policy %T with nofullpad", p)
	}
	inner := profileStub{}
	c := &quic.Config{PacketSizePolicy: NewFullPadPolicy(inner, nil)}
	romeGoodputQUIC(c)
	keep, ok := c.PacketSizePolicy.(romeBulkKeep)
	if ok && keep.PacketSize(200, 1472, false) != 201 {
		t.Fatal("a small packet skipped the wire policy")
	}
	if !ok || keep.Inner != (profileStub{}) {
		t.Fatalf("policy %T, want the wrapped one behind romeBulkKeep", c.PacketSizePolicy)
	}
	if got := keep.PacketSize(1280, 1472, false); got != 1280 {
		t.Fatalf("a 1280-byte packet became %d", got)
	}
	c = &quic.Config{PacketSizePolicy: NewFullPadPolicy(nil, nil)}
	if romeGoodputQUIC(c); c.PacketSizePolicy != nil {
		t.Fatalf("policy %T, want none", c.PacketSizePolicy)
	}
}

type profileStub struct{}

func (profileStub) PacketSize(size, _ int, _ bool) int { return size + 1 }
