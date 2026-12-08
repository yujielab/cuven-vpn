package cuventransport

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/internal/fec"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The R18 experiment udpfec, relay side (exp:udpfec via -rome-exp, off by default; core/romeclient/udpfec.go has
// the design): with the switch on, the relay offers ROME_SETTINGS UDP_FEC=1, gives every carrier Q session stream
// with HTTP Datagrams an FECSession that takes the client's envelopes at once, and sends its own UDP payloads
// through it once the client's ROME_SETTINGS took the offer up. The FECSession, its encoder and decoder are
// Solomon's (fec_session.go), unchanged; a relay bounds the sessions holding codec memory with romeFECSlots.

const romeExpUDPFEC = "udpfec"

// romeFECSlots bounds the Rome sessions holding FEC codec memory at once (about 180 KB each while in use).
var romeFECSlots = NewFECSlots(1024)

// RomeFECCounters are the relay's udpfec counters across its Rome sessions.
var RomeFECCounters FECCounters

// romeFECPort is an FECSession's port over one session stream's HTTP Datagrams. SendFEC runs under the
// FECSession's lock (then the control's), so buf needs no lock of its own.
type romeFECPort struct {
	c    *romeControl
	conn *quic.Conn
	room func() int
	buf  []byte
}

func (p *romeFECPort) SendFEC(kind Kind, payload []byte) error {
	k := byte(rome.FECKindData)
	if kind == Repair {
		k = rome.FECKindRepair
	}
	p.buf = append(append(p.buf[:0], rome.FECFlowID, k), payload...)
	p.c.mu.Lock()
	if p.c.closed {
		p.c.mu.Unlock()
		return ErrFECRefused
	}
	err := p.c.datagram(p.buf)
	p.c.mu.Unlock()
	if err == nil {
		return nil
	}
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); tooLarge {
		return err // FECSession.Send reports false: the payload goes plain
	}
	return ErrFECRefused
}

// Room is the session stream's HTTP Datagram room, less the envelope flow ID, plus the Solomon envelope overhead
// FECSession takes off (an HTTP Datagram has none).
func (p *romeFECPort) Room() int {
	return p.room() - rome.FECEnvelopeHeader + v3Overhead
}

func (p *romeFECPort) RTT() (time.Duration, time.Duration) {
	if p.conn == nil {
		return 0, 0
	}
	st := p.conn.ConnectionStats()
	return st.SmoothedRTT, st.MinRTT
}

func (p *romeFECPort) NoteFEC(int) {}

// romeFECOffered reports whether this relay offers udpfec.
func romeFECOffered() bool { return exp.On(romeExpUDPFEC) }

// startFEC gives a carrier Q control with datagrams its FECSession; room is the HTTP Datagram payload room.
func (c *romeControl) startFEC(conn *quic.Conn, room func() int) {
	if !romeFECOffered() || c.datagram == nil {
		return
	}
	c.fec = NewFECSession(&romeFECPort{c: c, conn: conn, room: room}, romeFECSlots, &RomeFECCounters, false)
	c.fecRoom = room
	c.fecTx.Total = &RomeFECSplit
}

// stopFEC ends the control's FECSession (the stream ended).
func (c *romeControl) stopFEC() {
	if c.fec != nil {
		c.fec.Close()
	}
}

// takeFEC applies the client's ROME_SETTINGS: UDP_FEC=1 starts sending through FEC.
func (c *romeControl) takeFEC(set rome.Settings) {
	if c != nil && c.fec != nil && set.Get(rome.SettingUDPFEC, 0) == 1 {
		c.fecSend.Store(true)
	}
}

// sendFEC sends a flow's payload as an envelope, or split into several; false when it must go plain (FEC not taken
// up, or too large even split).
func (c *romeControl) sendFEC(id uint64, payload []byte) bool {
	if c.fec == nil || !c.fecSend.Load() {
		return false
	}
	return c.fecTx.Send(c.fec, rome.AppendDatagramPayload(make([]byte, 0, 8+len(payload)), id, payload), c.fecRoom())
}

// RomeFECMessageRoom is the largest FEC message (an HTTP Datagram payload, or a piece of one) that goes in one
// protected envelope at an HTTP Datagram room of datagramRoom bytes.
func RomeFECMessageRoom(datagramRoom int) int {
	return min(datagramRoom-rome.FECEnvelopeHeader, MaxPayloadSize) - SeqDataHeader
}

// RomeFECSender sends one side's UDP payloads through its FECSession, splitting those over the room
// (rome.Fragments). Safe for concurrent use.
type RomeFECSender struct {
	id atomic.Uint32
	// Split counts payloads sent in pieces; Total, when set, too (a relay's count across its sessions).
	Split atomic.Uint64
	Total *atomic.Uint64
}

// RomeFECSplit counts the relay's UDP payloads sent in pieces across its Rome sessions.
var RomeFECSplit atomic.Uint64

// Send sends msg (an HTTP Datagram payload) through s, whole when it fits, else in pieces; false when it must go
// plain (over MaxFragments pieces, or the session refused it).
func (t *RomeFECSender) Send(s *FECSession, msg []byte, datagramRoom int) bool {
	room := min(RomeFECMessageRoom(datagramRoom), fec.MaxProtected)
	if len(msg) <= room {
		return s.Send(msg)
	}
	pieces := rome.Fragments(msg, uint16(t.id.Add(1)), room)
	if pieces == nil {
		return false
	}
	t.Split.Add(1)
	if t.Total != nil {
		t.Total.Add(1)
	}
	for _, p := range pieces {
		if !s.Send(p) {
			return true // the room shrank under us: this payload is lost, as UDP may be
		}
	}
	return true
}

// RomeFECJoiner turns one side's received FEC messages back into HTTP Datagram payloads. Safe for concurrent use.
type RomeFECJoiner struct {
	mu sync.Mutex
	r  rome.Reassembler
}

// Message delivers the flow payload msg carries: itself, or a split payload once its last piece arrived. Malformed
// messages and reserved flow IDs are dropped.
func (j *RomeFECJoiner) Message(msg []byte, deliver func(flow uint64, payload []byte)) {
	id, rest, err := rome.ParseDatagramPayload(msg)
	if err != nil {
		return
	}
	if id == rome.FECFragFlowID {
		j.mu.Lock()
		whole, err := j.r.Add(rest)
		j.mu.Unlock()
		if err != nil || whole == nil {
			return
		}
		if id, rest, err = rome.ParseDatagramPayload(whole); err != nil {
			return
		}
	}
	if id <= rome.MaxFlowID {
		deliver(id, rest)
	}
}

// RomeFECEnvelope splits an HTTP Datagram payload on flow 0 (after the flow ID) into the envelope's kind and body.
func RomeFECEnvelope(b []byte) (Kind, []byte, bool) {
	if len(b) < 1 {
		return 0, nil, false
	}
	switch b[0] {
	case rome.FECKindData:
		return SeqData, b[1:], true
	case rome.FECKindRepair:
		return Repair, b[1:], true
	}
	return 0, nil, false
}

// fecDatagram takes a client envelope and hands the payloads it yields to their flows.
func (s *romeSession) fecDatagram(c *romeControl, b []byte) {
	if c == nil || c.fec == nil {
		return // not offered: unknown flows are dropped (§7.2)
	}
	kind, b, ok := RomeFECEnvelope(b)
	if !ok {
		return
	}
	c.fec.Receive(kind, b, func(msg []byte) { c.fecRx.Message(msg, s.udpFromClient) })
}
