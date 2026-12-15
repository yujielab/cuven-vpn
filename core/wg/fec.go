package wg

import (
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// DESIGN19 LOSSY-1 on the client (cuventransport/fec_session.go holds the logic; handoff/shield-lossy1.md is the
// specification): on an HTTPS/3 carrier whose relay granted fec, every Data message goes as a SeqData envelope with
// repairs sized to the loss the relay reports, and the relay's SeqData and Repair envelopes are opened through the
// carrier session's FECSession. Asked only when Config.LossRepair is set (the app's 实验性 row, never in 高安全 or
// 智能). Split steps aside: the relay never grants both.

// fecRecovered bounds the messages a repair or a SeqData recovered beyond the one open returns, waiting for receive.
const fecRecovered = 256

// fecRecoveredOrdered is fecRecovered while R18's ordered loss repair is switched on: a filled gap releases every
// packet held behind it at once (cuventransport/fec_order.go holds up to 2048).
const fecRecoveredOrdered = 4096

// newCarrierFEC gives ac its FECSession when its carrier is HTTPS/3 and the relay granted fec; it closes with the
// carrier.
func (m *carrierManager) newCarrierFEC(ac *activeCarrier) {
	c, h3 := ac.conn.(*https3Carrier)
	if h3 && labReliableDebug.Load() != nil {
		go c.labDebugLoop(m) // a lab aid (reliable_debug.go)
	}
	if !h3 || !ac.conn.relayFeatures().Granted(cuventransport.NegFEC) {
		return
	}
	ac.fec = cuventransport.NewFECSession(clientFECPort{m: m, ac: ac, c: c}, nil, &m.fecCounters, m.currentHint().Constrained())
	ac.fec.SetCoverMessages(true) // P6 (cuventransport/fec_cover.go)
	if c.gated {
		ac.fec.SetRepairGate(c.gateState.Paused) // no repair for what rides the stream (gated.go)
	}
	if ac.conn.relayFeatures().Granted(cuventransport.NegOrd) {
		ac.fec.SetOrdered(m.queueFEC) // R18 ordered loss repair (cuventransport/fec_order.go)
	}
	go func() {
		<-ac.conn.done()
		ac.fec.Close()
	}()
}

// AmbientLoss is cuventransport.FECLossObserver: the relay-measured loss of this side's sends goes to the carrier's
// loss-tolerant controller, if one is in place (r17).
func (p clientFECPort) AmbientLoss(f float64) { p.c.setAmbientLoss(f) }

// clientFECPort is an HTTPS/3 carrier session as its FECSession sees it.
type clientFECPort struct {
	m  *carrierManager
	ac *activeCarrier
	c  *https3Carrier
}

func (p clientFECPort) SendFEC(kind cuventransport.Kind, payload []byte) error {
	if err := p.c.ctx.Err(); err != nil {
		return err
	}
	if fecSealed.Load() {
		if headroom := p.c.sealHeadroom(); headroom >= 0 {
			// H1 for LOSSY-1: sealed once with the CONNECT-UDP prefix's room, handed to quic-go without a copy
			// (SendDatagramOwned), as plain Data is; the same envelope and the same queue rules as below.
			buf, err := p.ac.codec.SealLimitHeadroom(headroom, cuventransport.ClientToServer, kind, payload, p.c.maxEnvelope())
			if err != nil {
				return err
			}
			if !p.c.queue.PushDataTagBits(buf, tagSealed, sendq.Tag{}) {
				return cuventransport.ErrFECRefused
			}
			return nil
		}
	}
	envelope, err := p.ac.codec.SealLimit(cuventransport.ClientToServer, kind, payload, p.c.maxEnvelope())
	if err != nil {
		return err
	}
	if !p.c.queue.PushDataMarked(envelope, false) {
		return cuventransport.ErrFECRefused
	}
	return nil
}

func (p clientFECPort) Room() int { return p.c.maxEnvelope() }

// NoteFEC books repair and retransmission bytes under the data report's FEC tag, never as data or cover.
func (p clientFECPort) NoteFEC(n int) { p.m.obf.bookFEC(cover.Upstream, n) }

// bookFEC books n bytes of LOSSY-1 repairs or retransmissions in dir (nothing without the 混淆 layer).
func (o *clientObfuscation) bookFEC(dir cover.Direction, n int) {
	if o != nil {
		o.ledger.Add(dir, cover.SourceFEC, n)
	}
}

func (p clientFECPort) RTT() (time.Duration, time.Duration) {
	st := p.c.stats()
	return st.srtt, st.minRTT
}

// sendFEC sends a Data message through ac's FECSession; sent is false when ac has none or the message does not fit
// a SeqData envelope (the caller seals plain Data). wire and framing are estimates (the envelope's padding is the
// policy's and not reported back): the message and the SeqData framing.
func sendFEC(ac *activeCarrier, kind cuventransport.Kind, payload []byte) (wire, framing int, sent bool) {
	if ac.fec == nil || kind != cuventransport.Data || !ac.fec.Send(payload) {
		return 0, 0, false
	}
	framing = envelopeOverhead + cuventransport.SeqDataHeader
	return len(payload) + framing, framing, true
}

// openFEC takes a SeqData or Repair payload received on ac: the first message it yields goes to dst (its length is
// returned with true), the others wait in m.fecQueue for receive.
func (m *carrierManager) openFEC(ac *activeCarrier, kind cuventransport.Kind, payload, dst []byte) (int, bool) {
	if ac.fec == nil {
		return 0, false
	}
	n, got, _ := ac.fec.ReceiveInto(kind, payload, dst, m.queueFEC)
	return n, got
}

// queueFEC hands a message openFEC did not return to receive through m.fecQueue.
func (m *carrierManager) queueFEC(msg []byte) {
	select {
	case m.fecQueue <- msg:
	default:
		m.fecCounters.LocalDrops.Add(1) // receive is behind: like a full socket buffer
	}
}

// FECStats are the client's LOSSY-1 counters (all carriers of the tunnel).
type FECStats struct {
	RepairsSent, RepairBytes, Retransmits, RetransmitBytes, Recovered, OverBudget, NackOutOfRing, NacksSent,
	LocalDrops uint64
	Level int // the current carrier's repair level (0: off)
	// PathLoss is the current carrier's upload path loss before repair as the relay measured it (FECSession.LossRate);
	// HasPathLoss is false without an fec session.
	PathLoss    float64
	HasPathLoss bool
}

// FEC returns the tunnel's LOSSY-1 counters.
func (t *Tunnel) FEC() FECStats {
	c := &t.mgr.fecCounters
	s := FECStats{RepairsSent: c.RepairsSent.Load(), RepairBytes: c.RepairBytes.Load(), Retransmits: c.Retransmits.Load(),
		RetransmitBytes: c.RetransmitByte.Load(), Recovered: c.Recovered.Load(), OverBudget: c.OverBudget.Load(),
		NackOutOfRing: c.NackOutOfRing.Load(), NacksSent: c.NacksSent.Load(), LocalDrops: c.LocalDrops.Load()}
	if ac := t.mgr.current.Load(); ac != nil && ac.fec != nil {
		s.Level = ac.fec.Level()
		s.PathLoss, s.HasPathLoss = ac.fec.LossRate(), true
	}
	return s
}

// fecSealed (hot path, on by default; SetFECSealed): LOSSY-1's SeqData and Repair envelopes take H1's sealed
// datagram path when the carrier has it (hotpath.go), instead of a second copy into the CONNECT-UDP frame and a third
// in quic-go. Off, they take the queued path as before. Nothing changes on the wire.
var fecSealed atomic.Bool

func init() { fecSealed.Store(true) }

// SetFECSealed sets fecSealed (a lab switch: the app never sets it).
func SetFECSealed(on bool) { fecSealed.Store(on) }

// lossRepair is the app's 实验性 switch (EnableLossRepair): tunnels connecting afterwards ask for fec as if
// Config.LossRepair were set.
var lossRepair atomic.Bool

// EnableLossRepair turns 隧道丢包修复 on or off for carriers connected from now on (the mobile row; never in 高安全 or
// 智能, which the row's Excludes enforce).
func EnableLossRepair(on bool) { lossRepair.Store(on) }
