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
// flow FECDataFlowID (the envelope's message is the HTTP Datagram payload of §7.2: flow ID, then the UDP payload),
// adds repairs on FECRepairFlowID at the level the peer's loss reports call for (none on a clean path), and resends a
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
	id := uint64(rome.FECDataFlowID)
	if kind == cuventransport.Repair {
		id = rome.FECRepairFlowID
	}
	p.buf = rome.AppendDatagramPayload(p.buf[:0], id, payload)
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
	return p.a.MaxDatagramPayload() - quicvarint.Len(rome.FECDataFlowID) + fecEnvelopeOverhead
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
	m.fec = cuventransport.NewFECSession(&udpFECPort{a: a}, nil, &m.fecCounters, false)
	if offered {
		m.takeFECLocked(a)
	}
}

// stopFECLocked ends the attachment's FECSession; m.mu is held.
func (m *udpFlows) stopFECLocked() {
	if m.fec != nil {
		m.fec.Close()
	}
	m.fec, m.fecSend, m.fecOffer = nil, false, nil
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
func (m *udpFlows) fecDatagram(flowID uint64, b []byte) {
	m.mu.Lock()
	s := m.fec
	m.mu.Unlock()
	if s == nil {
		return // not taken up on this attachment: unknown flows are dropped (§7.2)
	}
	kind := cuventransport.SeqData
	if flowID == rome.FECRepairFlowID {
		kind = cuventransport.Repair
	}
	s.Receive(kind, b, func(msg []byte) {
		if id, payload, err := rome.ParseDatagramPayload(msg); err == nil && id <= rome.MaxFlowID {
			m.deliver(id, payload)
		}
	})
}

// sendFEC sends a flow's payload through s; false when it must go plain (s nil, or over the room).
func sendFEC(s *cuventransport.FECSession, id uint64, payload []byte) bool {
	if s == nil {
		return false
	}
	return s.Send(rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload))
}
