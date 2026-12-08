package ackhandler

import (
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: R18 research prototype (not in CUVEN.md's catalogue; off unless the lab sets the variable).
//
// Outage exit. After a blackout a sender whose window is full of packets the blackout swallowed can send only at
// its next PTO, and the PTO has doubled once per expiry: after an outage of T seconds the next probe is up to T
// seconds away, on both ends. Two changes, both off by default:
//
//   - kick: a 1-RTT packet arriving from the peer while ptoCount > 0 proves the path carries packets again, so one
//     probe goes out at once (once per PTO level) instead of at the backed-off timer. The probe carries new or lost
//     data and elicits an immediate ACK, which declares the swallowed packets lost and reopens the window.
//   - cap: with a positive cap the 1-RTT PTO never backs off beyond max(cap, the unscaled PTO), so one end probes at
//     least that often while it has unacknowledged data and the other end's kick answers within a round trip.
//
// CUVEN_QUIC_OUTAGE_EXIT=N turns the kick on; N > 0 is the cap in milliseconds (0: kick only).
var (
	outageKick   bool
	outagePTOCap time.Duration
)

func init() {
	v := os.Getenv("CUVEN_QUIC_OUTAGE_EXIT")
	if v == "" {
		return
	}
	ms, err := strconv.Atoi(v)
	if err != nil || ms < 0 {
		return
	}
	outageKick = true
	outagePTOCap = time.Duration(ms) * time.Millisecond
}

// outageExitOnReceive is ReceivedPacket's hook: see the kick above.
func (h *sentPacketHandler) outageExitOnReceive(l protocol.EncryptionLevel) {
	if !outageKick || !h.handshakeConfirmed || l != protocol.Encryption1RTT {
		return
	}
	if h.ptoCount == 0 {
		h.outageKickedAt = 0
		return
	}
	if h.ptoCount <= h.outageKickedAt || h.appDataPackets.numOutstanding == 0 {
		return
	}
	h.outageKickedAt = h.ptoCount
	if h.numProbesToSend == 0 {
		h.numProbesToSend = 1
		// skip a packet number in order to elicit an immediate ACK
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.hist.SkippedPacket(pn)
		h.ptoMode = SendPTOAppData
	}
}
