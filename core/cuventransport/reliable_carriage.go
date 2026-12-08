package cuventransport

import (
	"errors"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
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
// trm (which installs the same controller), the loss-tolerant downlink controller (trmController: -trm-cc). A
// reliable stream under NewReno would only move the collapse from the inner TCP to the outer window. A failed
// switch leaves the connection's controller as it was.
func (h *relayHub) applyReliableDownlink(conn *quic.Conn, granted grant) bool {
	if !(granted.bits.Has(NegRC) || granted.bits.Has(NegOrd)) || granted.bits&downlinkCC != 0 || conn == nil || (granted.bits.Has(NegTrm) && h.tcpTerm != nil) {
		return false
	}
	controller, counter := trmController(conn)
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
