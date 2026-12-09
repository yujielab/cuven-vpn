package cuventransport

import (
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/shaping/profile"
)

func TestLeanBulkPolicy(t *testing.T) {
	p := NewLeanBulkPolicy(profileStub{})
	for _, size := range []int{leanFloor, 1280, 1386, 1452} {
		if got := p.PacketSize(size, 1452, false); got != size {
			t.Fatalf("a %d-byte packet became %d", size, got)
		}
	}
	if got := p.PacketSize(leanFloor-1, 1452, false); got != leanFloor {
		t.Fatalf("a small packet skipped the inner policy: %d", got)
	}
	if got := NewLeanBulkPolicy(nil).PacketSize(200, 1452, false); got != 200 {
		t.Fatalf("no inner policy: %d", got)
	}
}

func TestLeanEnvelopePolicy(t *testing.T) {
	var p LeanEnvelopePolicy
	// A 1280-byte inner packet in WireGuard and envelope v4: 1333 B, which the buckets pad to 1360 or more.
	if got := p.TargetSize(ServerToClient, Data, 1333, 1420); got != 1333 {
		t.Fatalf("bulk Data envelope padded to %d", got)
	}
	if got := p.TargetSize(ServerToClient, SeqData, 1338, 1420); got != 1338 {
		t.Fatalf("bulk SeqData envelope padded to %d", got)
	}
	if got := BucketSize(0, 1333, 1420); got <= 1333 {
		t.Fatalf("the default buckets left 1333 at %d; the test's premise is gone", got)
	}
	for range 64 {
		got := p.TargetSize(ServerToClient, Data, 300, 1420)
		if got != 384 && got != 512 {
			t.Fatalf("a small Data envelope left the buckets: %d", got)
		}
		if got := p.TargetSize(ServerToClient, Probe, 1333, 1420); got == 1333 {
			t.Fatal("a probe lost its bucket")
		}
	}
	inner := LeanEnvelopePolicy{Inner: leanFixed(999)}
	if got := inner.TargetSize(ClientToServer, Data, 300, 1420); got != 999 {
		t.Fatalf("inner policy not used: %d", got)
	}
}

type leanFixed int

func (f leanFixed) TargetSize(Direction, Kind, int, int) int { return int(f) }

// The relay's listener takes the lean policy over the profile's wire policy, with every other switch on too; Rome's
// nofullpad keeps its own policy on a Rome listener.
func TestLeanWireRelayConfig(t *testing.T) {
	t.Cleanup(func() { SetLeanWire(false); exp.Set(""); profile.SetRelayWire(true); quic.SetMaxReceivePacketSize(0) })
	if _, ok := https3QUICConfig(RelayConfig{}, HTTPS3Options{}).PacketSizePolicy.(*FullPadPolicy); !ok {
		t.Fatal("no FullPad by default")
	}
	SetLeanWire(true)
	lean, ok := https3QUICConfig(RelayConfig{}, HTTPS3Options{}).PacketSizePolicy.(*LeanBulkPolicy)
	if !ok {
		t.Fatalf("policy %T with the lean wire", https3QUICConfig(RelayConfig{}, HTTPS3Options{}).PacketSizePolicy)
	}
	if _, ok := lean.Inner.(*profile.WirePolicy); !ok {
		t.Fatalf("small packets go to %T, want the profile's wire policy", lean.Inner)
	}
	if _, ok := https3QUICConfig(RelayConfig{}, HTTPS3Options{NoFullPad: true}).PacketSizePolicy.(*LeanBulkPolicy); !ok {
		t.Fatal("-fullpad=false dropped the lean policy")
	}
	exp.Set("nofullpad,pmtu1500,ackdec")
	if _, ok := https3QUICConfig(RelayConfig{}, HTTPS3Options{Rome: &RomeServer{}}).PacketSizePolicy.(romeBulkKeep); !ok {
		t.Fatal("Rome's nofullpad lost its policy beside the lean wire")
	}
	profile.SetRelayWire(false)
	if p := https3QUICConfig(RelayConfig{}, HTTPS3Options{}).PacketSizePolicy; p != nil {
		t.Fatalf("policy %T without the wire policy", p)
	}
}
