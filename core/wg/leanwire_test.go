package wg

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// solomon-goodput's lean wire on the client: the HTTP/3 carrier's packet policy keeps bulk-sized packets at their
// size instead of FullPad's maximum, and without wire shaping the envelopes skip the buckets when bulk-sized.
func TestLeanWireClient(t *testing.T) {
	t.Cleanup(func() { cuventransport.SetLeanWire(false); SetWireShaping(true); setFullPadMode(ModeUnset) })
	setFullPadMode(ModeStandard)
	if got := carrierPacketPolicy().PacketSize(1386, 1452, false); got != 1452 {
		t.Fatalf("FullPad off by default in 标准: %d", got)
	}
	cuventransport.SetLeanWire(true)
	p := carrierPacketPolicy()
	if _, ok := p.(*cuventransport.LeanBulkPolicy); !ok {
		t.Fatalf("policy %T with the lean wire", p)
	}
	if got := p.PacketSize(1386, 1452, false); got != 1386 {
		t.Fatalf("a 1386-byte packet became %d", got)
	}
	if _, ok := https3EnvelopePolicy(nil).(minimalSize); !ok {
		t.Fatal("wire shaping's minimal envelopes lost")
	}
	SetWireShaping(false)
	if _, ok := https3EnvelopePolicy(nil).(cuventransport.LeanEnvelopePolicy); !ok {
		t.Fatalf("envelope policy %T with the lean wire and no wire shaping", https3EnvelopePolicy(nil))
	}
	cuventransport.SetLeanWire(false)
	if https3EnvelopePolicy(nil) != nil {
		t.Fatal("the default buckets replaced")
	}
}
