package congestion

import (
	"testing"
	"time"

	icc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// exRecorder is an icc.SendAlgorithmEx that records the ACK events it gets.
type exRecorder struct {
	icc.SendAlgorithmEx
	events [][]icc.LostPacketInfo
}

func (r *exRecorder) OnCongestionEventEx(_ protocol.ByteCount, _ monotime.Time, _ []icc.AckedPacketInfo, lost []icc.LostPacketInfo) {
	r.events = append(r.events, lost)
}

// The built-ins never hear of a NoCongestion loss, as the senders run directly never do: an event of only such
// losses is not forwarded, and in a mixed event they are left out.
func TestBuiltinSkipsNoCongestion(t *testing.T) {
	rec := &exRecorder{}
	b := &builtin{bbr: true, ex: rec}
	b.OnAckEvent(AckEvent{Time: time.Now(), Lost: []LostPacket{{PacketNumber: 1, Bytes: 1400, NoCongestion: true}}})
	if len(rec.events) != 0 {
		t.Fatalf("a NoCongestion-only event was forwarded: %v", rec.events)
	}
	b.OnAckEvent(AckEvent{Time: time.Now(), Lost: []LostPacket{{PacketNumber: 2, Bytes: 1200}, {PacketNumber: 3, Bytes: 1400, NoCongestion: true}}})
	if len(rec.events) != 1 || len(rec.events[0]) != 1 || rec.events[0][0].PacketNumber != 2 {
		t.Fatalf("forwarded %v, want only packet 2", rec.events)
	}
}

// spuriousRecorder records the spurious losses its sender hears.
type spuriousRecorder struct {
	builtinSender
	spurious []protocol.PacketNumber
}

func (r *spuriousRecorder) OnSpuriousLoss(pn protocol.PacketNumber) {
	r.spurious = append(r.spurious, pn)
}

// The spurious report of a NoCongestion loss a built-in skipped is not forwarded either; other ones are.
func TestBuiltinSkipsSpuriousOfSkipped(t *testing.T) {
	for _, withEx := range []bool{true, false} { // BBR takes ACK events, NewReno does not
		rec := &spuriousRecorder{}
		b := &builtin{s: rec}
		if withEx {
			b.ex = &exRecorder{}
		}
		b.OnAckEvent(AckEvent{Time: time.Now(), Lost: []LostPacket{
			{PacketNumber: 7, Bytes: 1200, NoCongestion: true, Abandoned: true},
			{PacketNumber: 9, Bytes: 1400, NoCongestion: true}, // a lost MTU probe: never reported spurious, not kept
		}})
		if len(b.skipped) != 1 {
			t.Fatalf("kept %v, want only the abandoned packet", b.skipped)
		}
		b.OnSpuriousLoss(7)
		b.OnSpuriousLoss(8)
		if len(rec.spurious) != 1 || rec.spurious[0] != 8 {
			t.Fatalf("with ACK events %v: forwarded spurious losses %v, want [8]", withEx, rec.spurious)
		}
	}
}

// BBRv1BDPProbe (patch 29) installs the 0.75 PROBE_RTT gain on the sender it starts, and on the one a migration
// starts again; BBRv1 keeps the minimum window (gain 0).
func TestBDPProbeInstallsGain(t *testing.T) {
	type gainer interface{ ProbeRTTGain() float64 }
	for _, c := range []struct {
		name string
		ctrl Controller
		want float64
	}{{"BBRv1", BBRv1(), 0}, {"BBRv1BDPProbe", BBRv1BDPProbe(), 0.75}} {
		b := c.ctrl.(*builtin)
		for start := range 2 {
			b.Start(State{Now: time.Now(), RTT: utils.NewRTTStats(), MaxDatagramSize: 1200})
			g, ok := b.s.(gainer)
			if !ok {
				t.Fatalf("%s: the sender is %T, not BBR", c.name, b.s)
			}
			if got := g.ProbeRTTGain(); got != c.want {
				t.Fatalf("%s, start %d: PROBE_RTT gain %v, want %v", c.name, start+1, got, c.want)
			}
		}
	}
}
