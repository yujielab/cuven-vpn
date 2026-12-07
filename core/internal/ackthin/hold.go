package ackthin

// Holder: the cross-batch ACK hold (DESIGN19 anti-classification, the inner ACK stream; switch "ack-shape").
//
// Thin only merges pure ACKs that share a write batch, and on iOS most batches hold one packet, so during a download
// every second inner segment still costs the uplink one tunnel envelope: an upstream of small packets at a fixed
// cadence and an up/down packet ratio near 0.5, the inner-ACK tell. A Holder keeps the newest pure ACK of a busy flow
// for at most Hold (a few milliseconds), and a later pure ACK of the same flow that supersedes it (the rule Thin uses:
// same sequence number, window, traffic class and option layout, higher acknowledgment number) replaces it. At most
// MaxMerge ACKs are folded into one, so the sender still gets an ACK at least every MaxMerge×2 segments and ACK
// clocking keeps working; when the hold expires the held ACK leaves as it is.
//
// Nothing else is delayed or reordered within a flow:
//   - the first ACK of a flow that has been quiet for Active leaves at once (no added latency on request/response
//     exchanges and at the start of a burst);
//   - a duplicate ACK (same acknowledgment number as the flow's last ACK) flushes the held one and leaves at once, so
//     fast retransmit sees the whole run;
//   - any other TCP packet of the flow (data, SYN/FIN/RST, SACK, CE, options) flushes the held ACK first, then leaves;
//   - a packet that may be TCP but whose flow cannot be read flushes every held ACK first.
//
// Packets of other flows may overtake a held ACK; that is never a reordering within a flow. The Holder keeps, per
// recently seen flow, its addresses and ports, the last acknowledgment number and one held packet, in memory only, in
// a fixed table (no allocation per packet); an entry is reused once its flow has been quiet for Active.

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	// DefaultHold is the longest a pure ACK waits for a successor. Below a typical inner RTT by an order of
	// magnitude, and close to the ACK pacing a QUIC receiver with ACK decimation shows.
	DefaultHold = 2 * time.Millisecond
	// MaxHold caps Hold: never delay an ACK by more than a few milliseconds.
	MaxHold = 4 * time.Millisecond
	// DefaultMaxMerge is how many pure ACKs at most fold into one. With a receiver that ACKs every second segment the
	// sender then sees one ACK per 8 segments at most, which every current congestion controller (byte counting)
	// handles without losing goodput.
	DefaultMaxMerge = 4
	// DefaultActive is how recent a flow's last ACK must be for the next one to be held.
	DefaultActive = 50 * time.Millisecond

	holdFlows = 32  // flows tracked at once
	holdBytes = 128 // largest pure ACK held (IPv6 + TCP with timestamps is 72 B)
)

type holdEntry struct {
	key     [37]byte // IP version, addresses and ports
	keyLen  uint8
	used    bool
	last    int64  // when the flow's last pure ACK arrived, unix nanoseconds
	lastAck uint32 // its acknowledgment number
	held    bool
	merged  int   // ACKs folded into the held one, itself included
	due     int64 // when the held ACK must leave
	buf     [holdBytes]byte
	n       int
	l4      int
}

// Holder holds and merges pure TCP ACKs across write batches. Create it with NewHolder; Close stops its timer.
type Holder struct {
	hold     time.Duration
	maxMerge int
	active   time.Duration
	now      func() time.Time
	// write sends a packet into the tunnel. It is called with the Holder's lock held, from Shape's caller or from the
	// timer, so packets of one flow leave in order and a held buffer is never reused while it is being written.
	write func([]byte) error

	mu      sync.Mutex
	entries [holdFlows]holdEntry
	timer   *time.Timer
	armedAt int64 // the deadline the timer is set for, 0 when idle
	closed  bool

	examined, merged, heldCount uint64
}

// NewHolder returns a Holder that sends through write. hold ≤ 0 takes DefaultHold and is capped at MaxHold;
// maxMerge < 2 takes DefaultMaxMerge.
func NewHolder(hold time.Duration, maxMerge int, write func([]byte) error) *Holder {
	if hold <= 0 {
		hold = DefaultHold
	}
	hold = min(hold, MaxHold)
	if maxMerge < 2 {
		maxMerge = DefaultMaxMerge
	}
	h := &Holder{hold: hold, maxMerge: maxMerge, active: DefaultActive, now: time.Now, write: write}
	h.timer = time.AfterFunc(time.Hour, h.expire)
	h.timer.Stop()
	return h
}

// Counts reports the packets examined, the pure ACKs held and the ACKs merged away (never sent), in memory only.
func (h *Holder) Counts() (examined, held, merged uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.examined, h.heldCount, h.merged
}

// Close sends every held ACK and stops the timer.
func (h *Holder) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.timer.Stop()
	h.flushAll()
}

// Shape sends packets through write, in order, holding and merging pure ACKs as described above. It stops at, and
// returns, the first error write returns other than one skip reports as skippable; sent counts the packets written.
func (h *Holder) Shape(packets [][]byte, skip func(error) bool) (sent int, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now().UnixNano()
	out := func(p []byte) error {
		if e := h.write(p); e != nil {
			if skip != nil && skip(e) {
				return nil
			}
			return e
		}
		sent++
		return nil
	}
	h.examined += uint64(len(packets))
	for _, packet := range packets {
		if h.closed {
			if err = out(packet); err != nil {
				return sent, err
			}
			continue
		}
		class, l4 := classify(packet)
		switch class {
		case classOther:
			err = out(packet)
		case classBarrier:
			h.flushAll()
			err = out(packet)
		case classFlow:
			if i := h.find(packet, l4); i >= 0 {
				h.release(i)
			}
			err = out(packet)
		case classAck:
			err = h.ack(packet, l4, now, out)
		}
		if err != nil {
			return sent, err
		}
	}
	h.arm(now)
	return sent, nil
}

// ack handles one pure ACK.
func (h *Holder) ack(packet []byte, l4 int, now int64, out func([]byte) error) error {
	current, _ := pureAck(packet, l4)
	i := h.find(packet, l4)
	if i < 0 {
		i = h.claim(packet, l4, now)
		if i < 0 {
			return out(packet) // table full of held ACKs
		}
		e := &h.entries[i]
		e.last, e.lastAck = now, current.ack
		return out(packet) // a new or quiet flow: no hold
	}
	e := &h.entries[i]
	quiet := now-e.last > int64(h.active)
	duplicate := current.ack == e.lastAck
	e.last, e.lastAck = now, current.ack
	if e.held {
		heldAck := ack{packet: e.buf[:e.n], l4: e.l4}
		heldAck.seq = binary.BigEndian.Uint32(e.buf[e.l4+4:])
		heldAck.ack = binary.BigEndian.Uint32(e.buf[e.l4+8:])
		if !duplicate && e.merged < h.maxMerge && supersedes(&current, &heldAck) {
			// Replace the held ACK; keep its deadline, so no acknowledgment waits longer than hold.
			h.merged++
			e.merged++
			if e.merged >= h.maxMerge {
				e.held = false
				return out(packet)
			}
			return h.store(e, packet, l4)
		}
		h.release(i)
	}
	if quiet || duplicate || len(packet) > holdBytes {
		return out(packet)
	}
	e.merged = 1
	e.due = now + int64(h.hold)
	h.heldCount++
	return h.store(e, packet, l4)
}

func (h *Holder) store(e *holdEntry, packet []byte, l4 int) error {
	if len(packet) > holdBytes {
		e.held = false
		return h.write(packet)
	}
	e.n = copy(e.buf[:], packet)
	e.l4 = l4
	e.held = true
	return nil
}

// release sends entry i's held ACK, if any. Write errors are dropped: the ACK is redundant with later ones, and the
// caller's own packet reports the tunnel's state.
func (h *Holder) release(i int) {
	e := &h.entries[i]
	if !e.held {
		return
	}
	e.held = false
	_ = h.write(e.buf[:e.n])
}

func (h *Holder) flushAll() {
	for i := range h.entries {
		h.release(i)
	}
}

// arm sets the timer for the earliest held deadline.
func (h *Holder) arm(now int64) {
	var earliest int64
	for i := range h.entries {
		if e := &h.entries[i]; e.held && (earliest == 0 || e.due < earliest) {
			earliest = e.due
		}
	}
	if earliest == 0 || h.closed {
		return
	}
	if h.armedAt != 0 && h.armedAt <= earliest {
		return
	}
	h.armedAt = earliest
	h.timer.Reset(time.Duration(max(earliest-now, 0)))
}

// expire sends the held ACKs that are due (within a quarter of the hold, so one wake-up serves a cluster).
func (h *Holder) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.armedAt = 0
	if h.closed {
		return
	}
	now := h.now().UnixNano()
	slack := int64(h.hold / 4)
	for i := range h.entries {
		if e := &h.entries[i]; e.held && e.due <= now+slack {
			h.release(i)
		}
	}
	h.arm(now)
}

// flowKey writes packet's IP version, addresses and ports into key and returns the length used.
func flowKey(packet []byte, l4 int, key *[37]byte) uint8 {
	if packet[0]>>4 == 6 {
		key[0] = 6
		copy(key[1:33], packet[8:40])
		copy(key[33:37], packet[l4:l4+4])
		return 37
	}
	key[0] = 4
	copy(key[1:9], packet[12:20])
	copy(key[9:13], packet[l4:l4+4])
	return 13
}

func (h *Holder) match(e *holdEntry, packet []byte, l4 int) bool {
	if !e.used {
		return false
	}
	var key [37]byte
	return flowKey(packet, l4, &key) == e.keyLen && key == e.key
}

// find returns the entry of packet's flow, or -1.
func (h *Holder) find(packet []byte, l4 int) int {
	for i := range h.entries {
		if h.match(&h.entries[i], packet, l4) {
			return i
		}
	}
	return -1
}

// claim takes a free entry, or the one quiet longest that holds nothing, for packet's flow; -1 when every entry
// holds an ACK.
func (h *Holder) claim(packet []byte, l4 int, now int64) int {
	best := -1
	for i := range h.entries {
		e := &h.entries[i]
		if !e.used {
			best = i
			break
		}
		if e.held {
			continue
		}
		if best < 0 || e.last < h.entries[best].last {
			best = i
		}
	}
	if best < 0 {
		return -1
	}
	e := &h.entries[best]
	*e = holdEntry{used: true}
	e.keyLen = flowKey(packet, l4, &e.key)
	return best
}
