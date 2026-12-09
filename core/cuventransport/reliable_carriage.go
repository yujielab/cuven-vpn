package cuventransport

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// R18 robustness, a PROPOSAL behind a switch (default off): reliable carriage ("稳固承载") on the HTTPS/3 carrier.
//
// 高安全模式 keeps every inner packet inside WireGuard, so the relay never terminates TCP (no trm). On a lossy path
// every carrier loss is then an inner TCP loss and the inner TCP collapses (final matrix, 3 % loss: 0.68 Mbit/s
// against Hysteria 2's 18.5). Reliable carriage sends the session's envelopes as DATAGRAM capsules on the CONNECT-UDP
// request stream (RFC 9297 §3.5: the fallback every Solomon client and relay already implements) instead of QUIC
// DATAGRAM frames, under a loss-tolerant outer controller. QUIC then recovers carrier loss itself; the inner TCP
// sees delay, never loss, and the relay still sees only WireGuard ciphertext. No wire format changes: an old peer
// reads capsules today.
//
// The cost is head-of-line blocking on the one stream (a lost packet delays what follows it by about one RTT), so it
// is meant for paths with measured loss; see docs/research/R18-robustness.md for the measurements and the tells.

// reliableAll is the lab switch of the relay (cuven-wg-relay -reliable-carriage=all): every HTTPS/3 session's
// downlink goes as capsules, asked for or not. Never set in production; the negotiated form is NegRC.
var reliableAll atomic.Bool

// SetReliableCarriageAll is the lab switch (see reliableAll). Set it before the relay starts.
func SetReliableCarriageAll(on bool) { reliableAll.Store(on) }

// ReliableBacklogDelay is how much stream data a reliable sender leaves unsent in quic-go before it holds the next
// envelope in its send queue (where CoDel manages the wait): the connection's rate for this long, at least
// reliableMinBacklog. Small, so the standing queue is in the managed queue and not in the stream.
const (
	ReliableBacklogDelay = 5 * time.Millisecond
	reliableMinBacklog   = 16 << 10
	reliablePoll         = time.Millisecond
)

// ReliableBacklog is the unsent-bytes bound of a reliable sender at congestion window cwnd and smoothed RTT srtt.
func ReliableBacklog(cwnd uint64, srtt time.Duration) int {
	if srtt <= 0 {
		return reliableMinBacklog
	}
	return max(reliableMinBacklog, int(min(float64(cwnd)*float64(ReliableBacklogDelay)/float64(srtt), 1<<30)))
}

// ReliableStream is what a reliable sender needs of its request stream (http3's stream with quic-go patch 22).
type ReliableStream interface {
	TryWriteAll([]byte) error
	UnsentBytes() int
}

// AppendDatagramCapsule appends the DATAGRAM capsule carrying envelope under context ID 0 to dst.
func AppendDatagramCapsule(dst, envelope []byte) []byte {
	dst = quicvarint.Append(dst, uint64(datagramCapsule))
	dst = quicvarint.Append(dst, uint64(1+len(envelope)))
	dst = append(dst, 0)
	return append(dst, envelope...)
}

// SendReliable writes envelope as a capsule on stream, waiting (polling, until done closes) while more than
// backlog() bytes are unsent or the peer's flow-control window has no room. It reports false when done closed first
// or the stream failed. scratch is reused across calls by one writer.
func SendReliable(stream ReliableStream, envelope []byte, backlog func() int, done <-chan struct{}, scratch *[]byte) bool {
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return true
	}
	*scratch = AppendDatagramCapsule((*scratch)[:0], envelope)
	var timer *time.Timer
	for {
		var err error
		if stream.UnsentBytes()+len(*scratch) > backlog() {
			err = quic.ErrWouldBlock
		} else {
			err = stream.TryWriteAll(*scratch)
		}
		if err == nil {
			return true
		}
		if !errors.Is(err, quic.ErrWouldBlock) {
			return false
		}
		if timer == nil {
			timer = time.NewTimer(reliablePoll)
			defer timer.Stop()
		} else {
			timer.Reset(reliablePoll)
		}
		select {
		case <-done:
			return false
		case <-timer.C:
		}
	}
}

var _ ReliableStream = (*http3.Stream)(nil)

// applyReliableDownlink gives a session granted rc, and no downlink controller of its own (tcc, bb3, bb1) and no
// trm (which installs its own), plain BBRv1 (reliableController), never the loss-compensating -trm-cc losstol. A
// reliable stream under NewReno would only move the collapse from the inner TCP to the outer window. A failed
// switch leaves the connection's controller as it was.
func (h *relayHub) applyReliableDownlink(conn *quic.Conn, granted grant) bool {
	if reliableKeepController.Load() {
		return false
	}
	if !(granted.bits.Has(NegRC) || granted.bits.Has(NegOrd)) || granted.bits&downlinkCC != 0 || conn == nil || (granted.bits.Has(NegTrm) && h.tcpTerm != nil) {
		return false
	}
	// Plain BBRv1, whatever -trm-cc says (lead, SGT 12/9; docs/research/solomon-loss2.md §1): rc is what 高安全
	// asks for, and its download must answer loss as a BBR server does, never with loss compensation (losstol). Its
	// FOCI ratio is then a BBR server's, inside DESIGN19's baseline population.
	controller, counter := reliableController()
	ok := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		return trmSwitch(conn, controller) == nil
	}()
	if ok {
		h.counters.add(counter)
	}
	return ok
}

// reliableKeepController is a lab arm (solomon-loss2): an rc session keeps the connection's controller (NewReno
// unless the relay runs another), as 高安全's rule (DESIGN17 E4) asks. Never set in production.
var reliableKeepController atomic.Bool

// SetReliableKeepController sets reliableKeepController (lab only).
func SetReliableKeepController(on bool) { reliableKeepController.Store(on) }

// reliableController is an rc session's downlink controller: police.Wrap(solcc.BBRv1()), as a bb1 grant gets
// (the relay's -solomon-cc BBRv1 switches apply; none of them compensates loss).
func reliableController() (congestion.Controller, func(*RelayCounters) *atomic.Uint64) {
	return police.Wrap(solcc.BBRv1()), func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierCCBBR1 }
}

// labReliableDebug is a lab aid: a file every HTTPS/3 session started afterwards appends one line per second to
// (CUVEN_R18_DEBUG in the relay's environment, read by cuven-wg-relay's -reliable-carriage extension). Nil: off.
var labReliableDebug atomic.Pointer[string]

// SetLabReliableDebug sets labReliableDebug. Never set in production.
func SetLabReliableDebug(path string) { labReliableDebug.Store(&path) }

func (c *h3EnvelopeConn) labDebugLoop(done <-chan struct{}, fec *FECSession) {
	p := labReliableDebug.Load()
	if p == nil || *p == "" || c.conn == nil {
		return
	}
	f, err := os.OpenFile(*p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	start := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastSent, lastRecv, lastLost, lastPkts uint64
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		st := c.conn.ConnectionStats()
		overflow, codel := c.queue.Drops()
		line := fmt.Sprintf("relay +%.0fs down=%.2fMbit up=%.2fMbit cwnd=%d srtt=%s min=%s sentpk=%d lost=%d(+%d of %d) sendq=%d drops(of=%d codel=%d) unsent=%d reliable=%v",
			time.Since(start).Seconds(), float64(st.BytesSent-lastSent)*8/1e6, float64(st.BytesReceived-lastRecv)*8/1e6,
			st.CongestionWindow, st.SmoothedRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond), st.PacketsSent, st.PacketsLost,
			st.PacketsLost-lastLost, st.PacketsSent-lastPkts, c.queue.DataQueued(), overflow, codel, c.stream.UnsentBytes(), c.reliable.Load())
		lastSent, lastRecv, lastLost, lastPkts = st.BytesSent, st.BytesReceived, st.PacketsLost, st.PacketsSent
		if fec != nil {
			k := fec.counters
			held, filled, expired := fec.OrderStats()
			line += fmt.Sprintf(" fec(level=%d repairs=%d retx=%d recovered=%d nacks=%d outofring=%d localdrops=%d) ord(held=%d filled=%d expired=%d)",
				fec.Level(), k.RepairsSent.Load(), k.Retransmits.Load(), k.Recovered.Load(), k.NacksSent.Load(), k.NackOutOfRing.Load(),
				k.LocalDrops.Load(), held, filled, expired)
		}
		fmt.Fprintln(f, line)
	}
}

// reliableAQMScale: a sender that hides its loss from the inner stack (rc, ord) gives its queue manager (sendq's
// CoDel) this many times the carrier's smoothed RTT as the round trip of the flows it manages. Behind loss recovery
// the inner TCP's own round trip is two to three times the carrier's, and its ACK clock arrives in bursts of up to a
// round trip of packets (everything a filled gap releases). At the carrier's RTT, CoDel's interval (100 ms at 80 ms)
// is shorter than such a burst takes to leave, and on the bridge it dropped an inner packet about every two seconds
// with the queue empty on average: the inner CUBIC sat at half the link. Bridge, 3 % loss, 20 Mbit/s, 80 ms, n=3,
// upload/download Mbit/s: scale 1: 9.0/8.3; 3: 13.9/13.9; 6: 15.7/15.4; 10: 16.6/16.5; 20: 15.7/16.3. 8 gives CoDel
// an interval of 640 ms and a target of 32 ms at 80 ms.
var reliableAQMScale atomic.Int32

func init() { reliableAQMScale.Store(8) }

// SetReliableAQMScale sets reliableAQMScale (a lab switch; 1 is the DATAGRAM path's rule).
func SetReliableAQMScale(n int) { reliableAQMScale.Store(int32(max(1, n))) }

// ReliableAQMScale returns reliableAQMScale.
func ReliableAQMScale() int { return int(reliableAQMScale.Load()) }

// ReliableMinMessage: with rc, only Data messages longer than this ride the reliable stream; shorter ones (and
// every probe, keepalive and cover envelope) stay QUIC DATAGRAMs, lost when the path loses them, as without rc.
// A WireGuard transport message carrying a bare TCP ACK is 96 to 144 bytes (IPv4 or IPv6, timestamps, up to
// three SACK blocks), so the inner TCP's ACK path keeps no head-of-line delay: a lost ACK needs no recovery
// (the next one covers it), and holding later ACKs behind it only delays the sender's clock. DNS queries and
// other small datagrams keep their latency too. Ordered loss repair (ord) applies the same rule: its sender
// leaves such messages out of the numbered sequence.
const ReliableMinMessage = 160

// reliableMin is ReliableMinMessage, or 0 under the lab switch that sends every Data message on the stream.
var reliableMin atomic.Int32

func init() { reliableMin.Store(ReliableMinMessage) }

// SetReliableMin is the lab switch (0: every Data message is ordered, the arm without the small-message rule).
func SetReliableMin(n int) { reliableMin.Store(int32(max(0, n))) }

// ReliableMin returns the size up to which a Data message stays outside reliable carriage and ordered release.
func ReliableMin() int { return int(reliableMin.Load()) }

// tagStream marks a queued data envelope that goes as a capsule on the request stream (relay writeLoop).
const tagStream = 4

// P6 (docs/research/solomon-security-review.md, M2): cover takes the path data takes. Under rc (and the lab's
// reliableAll) and under the lossy capsule switch, a data envelope that QUIC would retransmit rides the request
// stream, and cover used to stay a QUIC DATAGRAM. An on-path observer who drops a few packets then saw a size-matched
// resend about one RTT later after the drops of data and none after the drops of cover: drops alone told the two
// apart. Now a cover envelope sized as a Data message longer than ReliableMin (CoverStream) follows the data rule of
// its session and its writer: on the stream wherever such a data envelope would be, a DATAGRAM wherever it would not.
// Which packets QUIC retransmits then depends on their size and the session's state, both of which cover shares with
// data, and never on whether they carry data.

// coverFollowsData is P6's lab switch: on (the default) cover takes the path data of its size takes; off, the former
// rule (cover always a plain Cover DATAGRAM), for the tell's test and the cost measurement only.
var coverFollowsData atomic.Bool

func init() { coverFollowsData.Store(true) }

// SetCoverFollowsData is the lab switch (coverFollowsData). Never cleared in production.
func SetCoverFollowsData(on bool) { coverFollowsData.Store(on) }

// CoverFollowsData reports coverFollowsData.
func CoverFollowsData() bool { return coverFollowsData.Load() }

// CoverStream reports whether a cover envelope sized as a Data message of asData bytes falls under the rule that
// puts a Data message of that size on the reliable stream (ReliableMin).
func CoverStream(asData int) bool { return coverFollowsData.Load() && asData > ReliableMin() }

// CoverTag is the send-queue tag of a cover envelope sized as asData (tagStream when CoverStream).
func CoverTag(asData int) uint8 {
	if CoverStream(asData) {
		return tagStream
	}
	return 0
}

// SendCoverCapsule writes a cover envelope as a capsule on stream, never waiting: when the stream's unsent backlog
// has no room for it, or the stream refuses it, the cover is dropped, which shows nothing on the wire (data waits
// in SendReliable instead). It reports whether the capsule was written.
func SendCoverCapsule(stream ReliableStream, envelope []byte, backlog int, scratch *[]byte) bool {
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return false
	}
	*scratch = AppendDatagramCapsule((*scratch)[:0], envelope)
	if stream.UnsentBytes()+len(*scratch) > backlog {
		return false
	}
	return stream.TryWriteAll(*scratch) == nil
}
