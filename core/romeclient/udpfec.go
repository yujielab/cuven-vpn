package romeclient

import (
	"errors"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// UDP FEC (exp:udpfec, on by default; negotiated per attachment): loss repair for UDP flows on carrier Q,
// with Solomon's LOSSY-1 machinery (cuventransport.FECSession over internal/fec) unchanged. The server offers it
// with ROME_SETTINGS UDP_FEC=1; a client with the switch on takes it up with its own ROME_SETTINGS UDP_FEC=1. From
// then on each side sends every UDP payload that fits the datagram room as a numbered envelope on the HTTP Datagram
// flow 0 (rome.FECFlowID; the envelope's message is the HTTP Datagram payload of §7.2: flow ID, then the UDP
// payload), adds repairs on the same flow at the level the peer's loss reports call for (none on a clean path), and resends a
// NACKed payload once while it is younger than 2·RTT + 50 ms. A payload over the room goes as before (§7.2).
//
// One FECSession per attachment: sequence numbers start again on every connection, and the decoder state goes
// with the connection. The client's FECSession exists from the attach; it sends through it once the server offered
// (the server sends envelopes only after the client's settings took the offer up).

// expUDPFEC is the switch's name.
const expUDPFEC = "udpfec"

// fecEnvelopeOverhead is what FECSession takes off its port's room for Solomon's envelope (v3Overhead), which an
// HTTP Datagram does not have: Room gives it back.
const fecEnvelopeOverhead = cuventransport.MaxDatagramSize - cuventransport.MaxPayloadSize

// rtter is a carrier that knows its connection's round trip times (carrier Q).
type rtter interface {
	rtt() (srtt, minRTT time.Duration)
}

func (q *qCarrier) rtt() (time.Duration, time.Duration) {
	st := q.conn.ConnectionStats()
	return st.SmoothedRTT, st.MinRTT
}

// RTT is the attachment's connection's smoothed and minimum round trip time (0 when unknown).
func (q *qCarrier) lossStats() (sent, lost uint64) {
	st := q.conn.ConnectionStats()
	return st.PacketsSent, st.PacketsLost
}

// senderFloor is the uplink's loss-tolerant sender's floor, for udpfec's gate (R21 loss-2a); not ok when the uplink
// runs another sender.
func (q *qCarrier) senderFloor() (losstol.FloorSample, bool) {
	return cuventransport.RomeSenderFloor(q.conn)
}

// senderFloorOf returns the attachment's connection's floor source, or nil when the carrier has none.
func senderFloorOf(a Attachment) func() (losstol.FloorSample, bool) {
	if at, ok := a.(*attachment); ok {
		if f, ok := at.c.(interface {
			senderFloor() (losstol.FloorSample, bool)
		}); ok {
			return f.senderFloor
		}
	}
	return nil
}

// lossStats returns the attachment's connection's packet counts, or nil when the carrier has none.
func lossStats(a Attachment) func() (uint64, uint64) {
	if at, ok := a.(*attachment); ok {
		if l, ok := at.c.(interface{ lossStats() (uint64, uint64) }); ok {
			return l.lossStats
		}
	}
	return nil
}

func (a *attachment) RTT() (time.Duration, time.Duration) {
	if r, ok := a.c.(rtter); ok {
		return r.rtt()
	}
	return 0, 0
}

// udpFECPort is an FECSession's port over one attachment's HTTP Datagrams. SendFEC runs under the session's lock,
// so buf needs none.
type udpFECPort struct {
	a   Attachment
	buf []byte
}

func (p *udpFECPort) SendFEC(kind cuventransport.Kind, payload []byte) error {
	k := byte(rome.FECKindData)
	if kind == cuventransport.Repair {
		k = rome.FECKindRepair
	}
	p.buf = append(append(p.buf[:0], rome.FECFlowID, k), payload...)
	err := p.a.SendDatagram(p.buf)
	if err == nil {
		return nil
	}
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); tooLarge || errors.Is(err, ErrNoDatagrams) {
		return err // not sent: FECSession.Send reports false and the payload goes plain
	}
	return cuventransport.ErrFECRefused // the connection is going: dropped, as UDP is
}

func (p *udpFECPort) Room() int {
	return p.a.MaxDatagramPayload() - rome.FECEnvelopeHeader + fecEnvelopeOverhead
}

func (p *udpFECPort) RTT() (time.Duration, time.Duration) {
	if r, ok := p.a.(interface {
		RTT() (time.Duration, time.Duration)
	}); ok {
		return r.RTT()
	}
	return 0, 0
}

func (p *udpFECPort) NoteFEC(int) {}

// udpFECSettings is the client's ROME_SETTINGS value taking FEC up.
var udpFECSettings = quicvarint.Append(quicvarint.Append(nil, rome.SettingUDPFEC), 1)

// The relay starts numbering fragments from scratch on each new connection,
// even when the flow IDs survive. Keep the joiner and sender with the codec.
type udpFEC struct {
	session *cuventransport.FECSession
	gate    *cuventransport.RomeFECGate
	tx      cuventransport.RomeFECSender
	rx      cuventransport.RomeFECJoiner
	send    bool // guarded by udpFlows.mu
}

// startFECLocked gives a new attachment its FECSession (carrier Q, switch on); m.mu is held.
func (m *udpFlows) startFECLocked(a Attachment) {
	m.stopFECLocked()
	if !exp.On(expUDPFEC) || a.Kind() != CarrierQ {
		return
	}
	f := &udpFEC{
		session: cuventransport.NewRomeFECSession(&udpFECPort{a: a}, nil, &m.fecCounters),
		gate:    cuventransport.NewRomeFECGate(lossStats(a)),
	}
	f.tx.Total = &m.fecSplit
	f.gate.Total = &m.fecGateOns
	f.gate.OnLoss = f.session.SeedLoss
	if cuventransport.RomeFECFloorRule() { // built in; udpfec-floor=off keeps the packet rule
		f.gate.Floor = senderFloorOf(a)
	}
	m.fec = f
}

// stopFECLocked ends the attachment's FECSession; m.mu is held.
func (m *udpFlows) stopFECLocked() {
	if m.fec != nil {
		m.fec.session.Close()
		m.fec = nil
	}
}

// offerFEC answers the current attachment's offer once. Settings can arrive
// before install, in which case install repeats the notification.
func (m *udpFlows) offerFEC(a Attachment) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.att != a || m.fec == nil || m.fec.send {
		return
	}
	if a.PostCapsules([]Capsule{{rome.CapsuleSettings, udpFECSettings}}) {
		m.fec.send = true
	}
}

// fecDatagram takes an envelope only on the connection that numbered it.
func (m *udpFlows) fecDatagram(a Attachment, b []byte) {
	m.mu.Lock()
	f := m.fec
	current := m.att == a
	m.mu.Unlock()
	if !current || f == nil {
		return
	}
	kind, b, ok := cuventransport.RomeFECEnvelope(b)
	if !ok {
		return
	}
	f.session.Receive(kind, b, func(msg []byte) {
		f.rx.Message(msg, func(id uint64, p []byte) { m.deliver(a, id, p) })
	})
}

// sendPayload sends a flow's payload whole or split; false when it must go plain.
func (f *udpFEC) sendPayload(a Attachment, id uint64, payload []byte) bool {
	if f == nil {
		return false
	}
	return f.tx.Send(f.session, rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload), a.MaxDatagramPayload())
}
