package romeclient

import (
	"errors"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The R18 experiment udpfec (exp:udpfec, off by default; not in ROME-v1): loss repair for UDP flows on carrier Q,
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

// startFECLocked gives a new attachment its FECSession (carrier Q, switch on); m.mu is held.
func (m *udpFlows) startFECLocked(a Attachment) {
	offered := m.fecOffer == a
	m.stopFECLocked()
	if !exp.On(expUDPFEC) || a.Kind() != CarrierQ {
		return
	}
	m.fec = cuventransport.NewRomeFECSession(&udpFECPort{a: a}, nil, &m.fecCounters)
	m.fecGate = cuventransport.NewRomeFECGate(lossStats(a))
	m.fecGate.Total = &m.fecGateOns
	m.fecGate.OnLoss = m.fec.SeedLoss
	if offered {
		m.takeFECLocked(a)
	}
}

// stopFECLocked ends the attachment's FECSession; m.mu is held.
func (m *udpFlows) stopFECLocked() {
	if m.fec != nil {
		m.fec.Close()
	}
	m.fec, m.fecGate, m.fecSend, m.fecOffer = nil, nil, false, nil
}

// takeFECLocked answers the server's offer and starts sending through FEC; m.mu is held.
func (m *udpFlows) takeFECLocked(a Attachment) {
	if m.fecSend {
		return
	}
	// The settings capsule goes ahead of any envelope on the stream; an envelope may still reach the server first
	// (datagrams and the stream are read apart): the server takes envelopes once it offered.
	if a.PostCapsules([]Capsule{{rome.CapsuleSettings, udpFECSettings}}) {
		m.fecSend = true
	}
}

// settings takes the server's ROME_SETTINGS on attachment a (its readCapsules, which may run before the attach).
func (m *udpFlows) settings(a Attachment, set rome.Settings) {
	if set.Get(rome.SettingUDPFEC, 0) != 1 || !exp.On(expUDPFEC) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.att == a && m.fec != nil {
		m.takeFECLocked(a)
		return
	}
	m.fecOffer = a
}

// fecDatagram takes an envelope from the server and delivers the payloads it yields.
func (m *udpFlows) fecDatagram(b []byte) {
	m.mu.Lock()
	s := m.fec
	m.mu.Unlock()
	if s == nil {
		return // not taken up on this attachment: unknown flows are dropped (§7.2)
	}
	kind, b, ok := cuventransport.RomeFECEnvelope(b)
	if !ok {
		return
	}
	s.Receive(kind, b, func(msg []byte) { m.fecRx.Message(msg, m.deliver) })
}

// sendFEC sends a flow's payload through s on a, whole or split; false when it must go plain (s nil, or too large).
func (m *udpFlows) sendFEC(s *cuventransport.FECSession, a Attachment, id uint64, payload []byte) bool {
	if s == nil {
		return false
	}
	return m.fecTx.Send(s, rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload), a.MaxDatagramPayload())
}
