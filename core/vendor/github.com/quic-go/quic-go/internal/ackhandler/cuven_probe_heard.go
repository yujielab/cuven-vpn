package ackhandler

import (
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 58, the reactive probe (Config.ProbeOnHeard, Conn.ProbeNow).
//
// Patches 37 and 46 shorten the wait after an outage by probing a silent path more often, and how often a sender
// probes a path that answers nothing is something an observer who blackholes the flow can read. This patch leaves
// the PTO timer alone: its expiries, their doubling and their two packets each are upstream's. It adds one probe on
// each of the two events that say the path may be back:
//
//   - a 1-RTT packet heard from the peer while PTOs run, without acknowledging anything new (patch 37's second
//     half, on its own);
//   - ProbeNow, the application's word that the local network changed (an OS path event).
//
// Either sends at most one probe per PTO interval (they share the mark the next PTO clears), only once the
// handshake is confirmed and only while application data is outstanding and a PTO has already expired. The probe
// carries data that waits or was lost, is ack-eliciting and counts in bytes in flight; its acknowledgement, not its
// sending, resets the PTO count, as in RFC 9002. A sender whose window is full of packets an outage swallowed
// therefore answers the path's return within a round trip instead of at its backed-off timer.
//
// What changes on the wire, exactly:
//
//   - Without either event (nothing heard, no ProbeNow) nothing: the same probes at the same times as upstream.
//   - With an event, one extra packet at the event's time. It does not restart the PTO alarm (SentPacket keeps the
//     space's last ack-eliciting send time for it), so if the path is still dead the timer-driven probes that
//     follow keep upstream's times and count: the difference is that one packet per PTO interval at most.
//   - An event that falls together with an expiring PTO adds nothing: the expiry sends upstream's two packets.
//
// So the probe is visible to whoever can cause or see the event: an observer who drops only one direction while
// the other end keeps sending sees the blocked sender answer with one probe per PTO interval, and a ProbeNow on a
// path that is still dead puts one packet on the wire that upstream would not have sent.

// SetProbeOnHeard gives the handler the connection's switch, read on every packet heard and every ProbeNow (the
// connection may arm it later, e.g. once a session is authorized). Nil is off.
func (h *sentPacketHandler) SetProbeOnHeard(on *atomic.Bool) { h.cuvenProbe.onHeard = on }

func (c *cuvenProbeCeiling) reactive() bool { return c.onHeard != nil && c.onHeard.Load() }

// ProbeNow queues one application-data probe if PTOs are running and none was queued since the last one; it
// reports whether it did. It needs SetProbeOnHeard, a ceiling or split pairs.
func (h *sentPacketHandler) ProbeNow() bool {
	c := &h.cuvenProbe
	if c.ceiling <= 0 && !c.split && !c.reactive() || c.heard || h.ptoCount == 0 || !h.handshakeConfirmed ||
		h.appDataPackets.numOutstanding == 0 {
		return false
	}
	c.heard = true
	if h.numProbesToSend == 0 {
		h.numProbesToSend = 1
		c.queued = true
	}
	h.ptoMode = SendPTOAppData
	return true
}

// cuvenReactiveSent reports whether the ack-eliciting packet being recorded is the queued reactive probe, and
// consumes the mark: SentPacket then leaves the PTO alarm where the last timer-driven send put it.
func (h *sentPacketHandler) cuvenReactiveSent(l protocol.EncryptionLevel) bool {
	c := &h.cuvenProbe
	if !c.queued || l != protocol.Encryption1RTT || h.numProbesToSend == 0 {
		return false
	}
	c.queued = false
	return !h.appDataPackets.lastAckElicitingPacketTime.IsZero()
}
