package congestion

import (
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// A SendAlgorithm performs congestion control
type SendAlgorithm interface {
	TimeUntilSend() monotime.Time
	HasPacingBudget(now monotime.Time) bool
	OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight protocol.ByteCount) bool
	GetCongestionWindow() protocol.ByteCount
	MaybeExitSlowStart()
	OnPacketAcked(number protocol.PacketNumber, priorInFlight protocol.ByteCount)
	OnCongestionEvent(number protocol.PacketNumber)
	OnSpuriousLoss(number protocol.PacketNumber)
	SetMaxDatagramSize(protocol.ByteCount)
}

// Cuven: AckedPacketInfo and LostPacketInfo describe one ACK event: the
// packets it acknowledged and those it declared lost.
type AckedPacketInfo struct {
	PacketNumber protocol.PacketNumber
	BytesAcked   protocol.ByteCount
}

type LostPacketInfo struct {
	PacketNumber protocol.PacketNumber
	BytesLost    protocol.ByteCount
	// Cuven: patch 19. NoCongestion marks a packet that left bytes in flight without a congestion signal; only an
	// installed congestion.Controller is told of it (congestion.LostPacket.NoCongestion).
	NoCongestion bool
	// Cuven: patch 19. Abandoned: a PTO probe abandoned it (congestion.LostPacket.Abandoned).
	Abandoned bool
}

// Cuven: SendAlgorithmEx is a sender that needs the bytes in flight when a
// packet is sent and one call per ACK event with what it acknowledged and
// declared lost (BBR). The ack handler then calls these instead of
// OnPacketSent, OnPacketAcked and the loss OnCongestionEvent.
type SendAlgorithmEx interface {
	SendAlgorithm
	// OnPacketSentInFlight: bytesInFlight excludes the packet being sent.
	OnPacketSentInFlight(sentTime monotime.Time, bytesInFlight protocol.ByteCount, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	OnCongestionEventEx(priorInFlight protocol.ByteCount, eventTime monotime.Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo)
	SetRTTStatsProvider(provider RTTStatsProvider)
}

// Cuven: RTTStatsProvider is what a SendAlgorithmEx reads of the connection's
// RTT statistics (*utils.RTTStats).
type RTTStatsProvider interface {
	MinRTT() time.Duration
	LatestRTT() time.Duration
	SmoothedRTT() time.Duration
}
