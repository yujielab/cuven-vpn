package cuventransport

import (
	"encoding/binary"
	"errors"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// DESIGN19 LOSSY-E, relay side (NEG dup, offered only with the relay's -flow-duplication, granted only to a client
// that asks, HTTPS/3 only): the relay sends one spaced copy of the WireGuard messages that start flows toward the
// client, so a single loss there does not cost the inner sender a full RTO. The relay holds no WireGuard keys, so it
// cannot see the inner packets; it copies what the WireGuard layer and timing show:
//
//   - handshake responses (and initiations from the server);
//   - the first transport message after FlowDupIdle without downstream data, which carries the start of what the
//     client asked for (a SYN-ACK, a DNS answer, the first bytes of a response);
//   - the burst tail: the last transport message before FlowDupTailGap of silence.
//
// Copies are drawn FlowDupSpacingMin–Max after their originals and the tail gap FlowDupTailGapMin–Max, and a copy is
// sealed in an envelope of its own (the size policy pads it afresh); what remains for an observer is a second datagram
// of about the original's size within 8–15 ms (REGISTRY §11.3). The client's WireGuard drops the copies (its replay
// window), so nothing reaches its inner stack twice. Copies are
// capped at FlowDupShare of the bytes sent plus FlowDupAllowance, the same budget as the client's
// (wg/flow_dup.go), and counted in FlowDupCopies.

const (
	// FlowDupSpacingMin and FlowDupSpacingMax bound the delay of a copy after its original, drawn uniformly for each
	// copy, so copies do not sit at one fixed offset from their originals (a classifier signal).
	FlowDupSpacingMin = 8 * time.Millisecond
	FlowDupSpacingMax = 15 * time.Millisecond
	// FlowDupTailGapMin and FlowDupTailGapMax bound the silence after which the last message of a burst is copied,
	// drawn uniformly for each burst.
	FlowDupTailGapMin = 4 * time.Millisecond
	FlowDupTailGapMax = 8 * time.Millisecond
	// FlowDupIdle is the downstream silence after which the next transport message counts as a flow start.
	FlowDupIdle = 50 * time.Millisecond
	// FlowDupShare and FlowDupAllowance bound the copies: at most FlowDupShare of the bytes sent, plus the
	// allowance.
	FlowDupShare     = 0.03
	FlowDupAllowance = 16 << 10

	wgMessageInitiation = 1
	wgMessageResponse   = 2
	wgMessageTransport  = 4
	wgKeepaliveSize     = 32
)

// FlowDupCopies counts the copies relays in this process have sent (LOSSY-E), for the cost read-out. A relay also
// counts into RelayConfig.FlowDupCopies when set (per relay, for tests).
var FlowDupCopies atomic.Uint64

// FlowDupSpacing draws the delay of one copy.
func FlowDupSpacing() time.Duration { return jitterBetween(FlowDupSpacingMin, FlowDupSpacingMax) }

// FlowDupTailGap draws the silence after which one burst's last message is copied.
func FlowDupTailGap() time.Duration { return jitterBetween(FlowDupTailGapMin, FlowDupTailGapMax) }

func jitterBetween(lo, hi time.Duration) time.Duration {
	return lo + time.Duration(mrand.Int64N(int64(hi-lo)+1))
}

// relayDup duplicates one session's downstream flow starts.
type relayDup struct {
	send    func(message []byte) error
	counter *atomic.Uint64 // the relay's own count, or nil
	now     func() time.Time
	after   func(time.Duration, func())

	mu        sync.Mutex
	stopped   bool
	sent      int64
	dups      int64
	lastData  time.Time // the last downstream transport message
	tail      []byte
	timer     *time.Timer
	epoch     uint64
	tailEpoch uint64
}

// errDupGated is a copy not sent because the session's data rides the reliable stream (gated_carriage.go).
var errDupGated = errors.New("flow-start copy: gated")

func newRelayDup(send func([]byte) error) *relayDup {
	return &relayDup{send: send, now: time.Now, after: func(d time.Duration, f func()) { time.AfterFunc(d, f) }}
}

// observe sees one WireGuard message the session sent toward the client.
func (d *relayDup) observe(message []byte) {
	if d == nil || len(message) < 4 {
		return
	}
	now := d.now()
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.epoch++
	d.sent += int64(len(message))
	copyIt := false
	isData := false
	switch binary.LittleEndian.Uint32(message[:4]) {
	case wgMessageInitiation, wgMessageResponse:
		copyIt = true
	case wgMessageTransport:
		if len(message) > wgKeepaliveSize {
			isData = true
			copyIt = d.lastData.IsZero() || now.Sub(d.lastData) >= FlowDupIdle
			d.lastData = now
		}
	}
	copied := copyIt && d.affordLocked(len(message))
	var c []byte
	if copied {
		c = append([]byte(nil), message...)
	}
	d.tail = d.tail[:0]
	if isData && !copied {
		d.tail = append(d.tail, message...)
		d.tailEpoch = d.epoch
		if d.timer == nil {
			d.timer = time.AfterFunc(FlowDupTailGap(), d.tailDue)
		} else {
			d.timer.Reset(FlowDupTailGap())
		}
	}
	d.mu.Unlock()
	if c != nil {
		d.after(FlowDupSpacing(), func() { d.sendCopy(c) })
	}
}

func (d *relayDup) affordLocked(n int) bool {
	if float64(d.dups+int64(n)) > FlowDupShare*float64(d.sent)+FlowDupAllowance {
		return false
	}
	d.dups += int64(n)
	return true
}

func (d *relayDup) tailDue() {
	d.mu.Lock()
	if d.stopped || d.tailEpoch != d.epoch || len(d.tail) == 0 || !d.affordLocked(len(d.tail)) {
		d.mu.Unlock()
		return
	}
	c := append([]byte(nil), d.tail...)
	d.tail = d.tail[:0]
	d.mu.Unlock()
	d.sendCopy(c)
}

func (d *relayDup) sendCopy(message []byte) {
	d.mu.Lock()
	stopped := d.stopped
	d.mu.Unlock()
	if stopped {
		return
	}
	if d.send(message) == nil {
		FlowDupCopies.Add(1)
		if d.counter != nil {
			d.counter.Add(1)
		}
	}
}

// stop ends the session's duplication; pending copies are not sent.
func (d *relayDup) stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	if d.timer != nil {
		d.timer.Stop()
	}
	d.tail = nil
}
