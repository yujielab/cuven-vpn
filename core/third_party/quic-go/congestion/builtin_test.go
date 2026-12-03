package congestion

import (
	"testing"
	"time"

	icc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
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
