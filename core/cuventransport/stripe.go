package cuventransport

import (
	"bufio"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
)

// TCP carrier striping (R18 robustness, sub-track tcp-stripe; 实验性, off on both ends unless switched on:
// docs/research/r18-robustness/tcp-stripe.md).
//
// One kernel TCP flow under random loss is held to the Mathis rate (about 1 Mbit/s at 3 % and 80 ms), whatever the
// tunnel does above it, and a phone cannot choose its kernel's congestion control. A striped session spreads one
// carrier session's envelopes over up to N TLS connections to the relay's TCP port:
//
//   - The first connection is the carrier as today (its request, its bearer, its codec, its lease). The client asks
//     with NEG position stp (a PROPOSAL, features.go) and a relay with striping on grants it: both travel in the
//     fixed-width x= items, so neither adds a byte. Relays without it grant nothing and the carrier runs as before.
//   - Each further connection is a new TLS connection with the same hello, authorized by its own bearer as any
//     carrier request is, whose Cuven-Client value is "j=<token>" padded to a client header's length: the
//     session's stripe id and an HMAC, under a secret both ends derive from the first connection's TLS exporter and
//     the relay key, of the joining connection's own exporter. A token is bound to both TLS connections: it proves
//     the joiner holds the relay key and the first connection's secrets, and it cannot be replayed on another
//     connection. A joined connection adds no session, no lease and no WireGuard socket: it only carries the first
//     connection's envelopes. The relay admits at most -tcp-stripe connections per session and refuses the rest.
//   - While a session has one connection, its envelopes travel as today's DATAGRAM capsules: a striped session
//     that never grows is byte for byte the plain carrier. From the moment a second connection has joined, each
//     side numbers what it sends, beginning on the first connection (so the numbered envelopes follow the plain
//     ones in that connection's order).
//   - A numbered envelope travels as a capsule of type stripeCapsule: a 32-bit sequence number, then the envelope.
//     The sender numbers envelopes as its writers take them from the session's one queue; the receiver puts them
//     back in order (Resequencer). Plain DATAGRAM capsules are delivered at once.
//   - Repair across members (StripeNackDelay; off when zero): a receiver whose hole outlives the delay names the
//     missing numbers in a capsule of type stripeNackCapsule, and the sender, which keeps its last stripeRing
//     envelopes, sends them again under their numbers on another member. A member stuck in a kernel
//     retransmission timeout then costs the session about a round trip, not the timeout. The receiver drops the
//     copy that arrives second.
//   - Retiring a connection loses nothing: the client stops taking envelopes for it and ends its request body; the
//     relay, at the body's end, stops too and sends a capsule of type stripeEndCapsule as its last; the client
//     closes the connection when that arrives.
//   - The adaptive rule (the client decides when to open connections) needs each sender's view of its own loss:
//     the client judges its kernel's counters (StripeJudge), and the relay judges its own and sends a capsule of
//     type stripeHintCapsule while its sender loses packets without a queue to blame. Nothing is sent on a path
//     without such loss.
//   - The scheduler is the pull of the writers: each member has one writer that takes a small batch from the shared
//     queue whenever its connection accepts more. A member whose kernel is in loss recovery does not come back for
//     more, so the others carry on (work conserving); TCP_NOTSENT_LOWAT keeps what a stalled member holds small.
const (
	// stripeJoinPrefix starts the Cuven-Client value of a joining connection's request; StripeJoined is the
	// Cuven-Relay value that admits it.
	stripeJoinPrefix = "j="
	StripeJoined     = "j=1"
	// StripeMaxMembers bounds the connections of one striped session.
	StripeMaxMembers = 16
	// stripeCapsule is the capsule type of a numbered envelope. It only exists inside TLS.
	stripeCapsule = 0x3c
	// StripeSoloBatch is the same while the session has one member: the plain carrier's coalescing.
	StripeSoloBatch = 16 << 10
	// stripeNackCapsule is the capsule type of a repair request: 32-bit sequence numbers.
	stripeNackCapsule = 0x3d
	// stripeEndCapsule is the last capsule a member sends on a connection that is being retired: everything it had
	// to send on it has been sent, so the other side may close the connection without losing an envelope.
	stripeEndCapsule = 0x3e
	// stripeHintCapsule is the relay's word to the client that its sender sees loss that is not its own queue's
	// (StripeJudge) while it has data to send: the client's adaptive rule then opens a further connection, as it
	// does for loss it sees on its own sender.
	stripeHintCapsule = 0x3f
	// StripeStall is how long one write to a joined connection may block before the connection is given up (its
	// kernel has made no progress for that long); the client then opens another.
	StripeStall = 10 * time.Second
	// stripeWindow is the resequencer's reach in envelopes (a power of two).
	stripeWindow = 4096
	// stripeRing is how many sent envelopes a sender keeps for repair (a power of two; at most about 0.75 MB).
	stripeRing = 512
	// stripeNackMax bounds the numbers of one repair request.
	stripeNackMax = 64
	// stripeRepairGap is the least time between two repairs of one envelope, and between two requests for one.
	stripeRepairGap = 150 * time.Millisecond
	// stripeAvoid is how long a repair waits for a member other than the one that carried the original.
	stripeAvoid = 30 * time.Millisecond
)

// Stripe tuning, read when a session starts (lab switches; the defaults are the measured choice).
var (
	// StripeBatch bounds what one writer takes from the queue per write while the session has several members: a
	// few envelopes, so that little is committed to a connection that then stalls.
	StripeBatch = 4 << 10
	// StripeHoleTimeout is how long the resequencer holds later envelopes back for a missing one before it
	// releases them. TCP delivers every envelope unless its connection dies, so a hole is a member in loss
	// recovery; the timeout bounds the wait when the member is dead or crawling. Zero waits without a timeout (the
	// byte bound still applies); negative turns resequencing off (every envelope is delivered as it arrives).
	StripeHoleTimeout = 1500 * time.Millisecond
	// StripeLowat, when positive, is TCP_NOTSENT_LOWAT for a striped session's connections: how much unsent data
	// the kernel holds per connection. The plain carrier's 16 KiB keeps writes cheap on one fast connection; a
	// connection in loss recovery that holds 16 KiB holds a dozen envelopes the others could have carried.
	StripeLowat int
	// StripeNackDelay is how long a hole must last before the receiver asks for its envelopes again on another
	// member; zero turns repair off. It should exceed the members' ordinary skew and sit near a round trip, where
	// the kernel's own fast retransmit has had its chance.
	StripeNackDelay time.Duration
	// StripeCoDelTarget, when positive, fixes the session queue's CoDel target (and an interval of twenty times
	// it) instead of following the first connection's round trip (lab tuning).
	StripeCoDelTarget time.Duration
	// StripeHoldBytes bounds the envelopes a resequencer holds (client and relay; the client's Network Extension
	// has about 50 MB in all).
	StripeHoldBytes = 1 << 20
)

// StripeKey is a striped session's identity: the id a joining request names and the secret that signs it. Both come
// from the first connection's TLS exporter and the relay key, so neither is ever sent.
type StripeKey struct {
	ID     [16]byte
	secret [32]byte
}

// NewStripeKey derives the session's StripeKey from its first connection.
func NewStripeKey(key []byte, first TLSSession) (StripeKey, error) {
	var k StripeKey
	if err := validateKey(key); err != nil {
		return k, err
	}
	material, err := exportHTTPS2Key(first, "EXPORTER-Cuven-H2-Stripe")
	if err != nil {
		return k, err
	}
	defer clear(material)
	derived, err := hkdf.Key(sha256.New, key, material, "cuven/stripe/v1", len(k.ID)+len(k.secret))
	if err != nil {
		return k, err
	}
	defer clear(derived)
	copy(k.ID[:], derived)
	copy(k.secret[:], derived[len(k.ID):])
	return k, nil
}

func (k StripeKey) mac(joiner TLSSession) ([]byte, error) {
	material, err := exportHTTPS2Key(joiner, "EXPORTER-Cuven-H2-Stripe-Join")
	if err != nil {
		return nil, err
	}
	defer clear(material)
	m := hmac.New(sha256.New, k.secret[:])
	m.Write([]byte("cuven/stripe/join/v1"))
	m.Write(material)
	return m.Sum(nil), nil
}

// JoinHeader is the Cuven-Client value of a joining connection's request: the token, then filler up to length
// (a carrier request's own Cuven-Client value), so the request is as long as the first connection's.
func (k StripeKey) JoinHeader(joiner TLSSession, length int) (string, error) {
	mac, err := k.mac(joiner)
	if err != nil {
		return "", err
	}
	value := stripeJoinPrefix + base64.RawURLEncoding.EncodeToString(append(k.ID[:len(k.ID):len(k.ID)], mac...))
	if pad := length - len(value) - len(", p="); pad > 0 {
		filler := make([]byte, (pad+1)/2)
		if _, err := rand.Read(filler); err != nil {
			return "", err
		}
		value += ", p=" + hex.EncodeToString(filler)[:pad]
	}
	return value, nil
}

// parseStripeJoin splits a joining request's header value into the stripe id and the MAC.
func parseStripeJoin(value string) (id [16]byte, mac []byte, ok bool) {
	v, found := strings.CutPrefix(strings.TrimSpace(value), stripeJoinPrefix)
	if !found {
		return id, nil, false
	}
	v, _, _ = strings.Cut(v, ",")
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(raw) != len(id)+sha256.Size {
		return id, nil, false
	}
	copy(id[:], raw)
	return id, raw[len(id):], true
}

// verifyJoin reports whether mac is the session's MAC of the joining connection.
func (k StripeKey) verifyJoin(joiner TLSSession, mac []byte) bool {
	want, err := k.mac(joiner)
	return err == nil && hmac.Equal(want, mac)
}

// AppendStripeCapsule appends envelope as a numbered capsule.
func AppendStripeCapsule(dst []byte, seq uint32, envelope []byte) []byte {
	dst = quicvarint.Append(dst, stripeCapsule)
	dst = quicvarint.Append(dst, uint64(4+len(envelope)))
	dst = binary.BigEndian.AppendUint32(dst, seq)
	return append(dst, envelope...)
}

// StripeCapsuleOverhead is the most a numbered capsule adds to its envelope.
const StripeCapsuleOverhead = 1 + 2 + 4

// StripeKind is what a member's capsule carried.
type StripeKind uint8

const (
	// StripePlain is a plain DATAGRAM capsule's envelope (the request flight).
	StripePlain StripeKind = iota
	// StripeNumbered is an envelope with its sequence number.
	StripeNumbered
	// StripeNack is a repair request: the payload is its sequence numbers (ParseStripeNack).
	StripeNack
	// StripeEnd is the sender's last capsule on a connection it retires.
	StripeEnd
	// StripeHint is the relay's report of loss on its sender that more connections would help with.
	StripeHint
)

// The adaptive rule's constants (both ends judge their own sender with them).
const (
	// StripeSampleEvery is how often a sender reads its connections' kernel counters.
	StripeSampleEvery = 250 * time.Millisecond
	// stripeLossWindow is how many samples a judgement looks back over.
	stripeLossWindow = 4
	// stripeGrowLoss and stripeGrowSegments: the path is lossy when at least this share of at least this many
	// segments sent in the window were retransmissions.
	stripeGrowLoss     = 0.005
	stripeGrowSegments = 20
	// stripeQueueRatio and stripeQueueSlack: a connection whose smoothed round trip rose above its minimum by more
	// than this in the window had a queue on its path, and its retransmissions do not count.
	stripeQueueRatio = 1.5
	stripeQueueSlack = 10 * time.Millisecond
)

// StripeDemand remembers whether a sender had envelopes waiting at any of the last samples: with several
// connections the queue is empty at most instants although the carrier is what holds the session back.
type StripeDemand struct {
	waited [stripeLossWindow]bool
	next   int
}

// Note records one sample and reports whether any sample of the window had envelopes waiting.
func (d *StripeDemand) Note(waiting bool) bool {
	d.waited[d.next%len(d.waited)] = waiting
	d.next++
	for _, w := range d.waited {
		if w {
			return true
		}
	}
	return false
}

// StripeSample is one reading of a connection's kernel counters by its sender.
type StripeSample struct {
	SRTT         time.Duration
	Out, Retrans uint64 // cumulative segments sent and retransmitted
}

// StripeJudge keeps one connection's recent samples for the adaptive rule. Retransmissions count as the path's loss
// only while the connection's smoothed round trip stays near its minimum: loss that comes with a standing queue is
// the connection filling its own bottleneck, which more connections do not help (TCP Veno's distinction). A path
// whose round trip jitters by more than the allowance is read as congested, and the session keeps one connection,
// as today.
type StripeJudge struct {
	samples []StripeSample
	min     time.Duration
}

// Add records a sample and returns the segments sent in the window and how many of them were retransmissions that
// count (none while the window saw a queue).
func (j *StripeJudge) Add(s StripeSample) (out, retrans uint64) {
	if s.SRTT > 0 && (j.min == 0 || s.SRTT < j.min) {
		j.min = s.SRTT
	}
	j.samples = append(j.samples, s)
	if len(j.samples) > stripeLossWindow+1 {
		j.samples = j.samples[1:]
	}
	first := j.samples[0]
	out = s.Out - first.Out
	if !j.queued() {
		retrans = s.Retrans - first.Retrans
	}
	return out, retrans
}

func (j *StripeJudge) queued() bool {
	limit := time.Duration(float64(j.min)*stripeQueueRatio) + stripeQueueSlack
	for _, s := range j.samples {
		if s.SRTT > limit {
			return true
		}
	}
	return false
}

// StripeLossy is the rule on a window's totals over a session's connections.
func StripeLossy(out, retrans uint64) bool {
	return out >= stripeGrowSegments && float64(retrans) >= stripeGrowLoss*float64(out)
}

// StripeEvidence turns a sender's lossy samples into the adaptive rule's verdict. Random loss keeps coming; a
// connection's own overshoot (the end of slow start, a probe into a full queue) is one burst whose
// retransmissions are over within a round trip or two. The path counts as lossy only while lossy samples within
// the last stripeEvidenceWindow span at least stripeEvidenceSpan and number at least stripeEvidenceHits.
type StripeEvidence struct {
	hits []time.Time
}

const (
	stripeEvidenceWindow = 3 * time.Second
	stripeEvidenceSpan   = 1500 * time.Millisecond
	stripeEvidenceHits   = 3
)

// Note records one sample's reading (lossy, by StripeLossy) and returns the verdict.
func (e *StripeEvidence) Note(lossy bool, now time.Time) bool {
	for len(e.hits) > 0 && now.Sub(e.hits[0]) > stripeEvidenceWindow {
		e.hits = e.hits[1:]
	}
	if lossy {
		e.hits = append(e.hits, now)
	}
	return lossy && len(e.hits) >= stripeEvidenceHits && now.Sub(e.hits[0]) >= stripeEvidenceSpan
}

// AppendStripeHint appends the relay's loss report.
func AppendStripeHint(dst []byte) []byte {
	dst = quicvarint.Append(dst, stripeHintCapsule)
	return quicvarint.Append(dst, 0)
}

// AppendStripeEnd appends the capsule that ends a retiring connection's direction.
func AppendStripeEnd(dst []byte) []byte {
	dst = quicvarint.Append(dst, stripeEndCapsule)
	return quicvarint.Append(dst, 0)
}

// AppendStripeNack appends a repair request for seqs (at most stripeNackMax of them).
func AppendStripeNack(dst []byte, seqs []uint32) []byte {
	seqs = seqs[:min(len(seqs), stripeNackMax)]
	dst = quicvarint.Append(dst, stripeNackCapsule)
	dst = quicvarint.Append(dst, uint64(4*len(seqs)))
	for _, seq := range seqs {
		dst = binary.BigEndian.AppendUint32(dst, seq)
	}
	return dst
}

// ParseStripeNack calls f for each sequence number of a repair request's payload.
func ParseStripeNack(payload []byte, f func(seq uint32)) {
	for ; len(payload) >= 4; payload = payload[4:] {
		f(binary.BigEndian.Uint32(payload))
	}
}

// StripeReader reads a member's capsules.
type StripeReader struct{ r *bufio.Reader }

// NewStripeReader reads capsules from r.
func NewStripeReader(r io.Reader) *StripeReader {
	return &StripeReader{r: bufio.NewReaderSize(r, capsuleReadBuffer)}
}

// Next reads the next capsule into scratch (at least MaxDatagramSize long): a numbered envelope with its sequence
// number, a plain DATAGRAM capsule's envelope, or a repair request's payload. Other capsules are skipped.
func (s *StripeReader) Next(scratch []byte) (payload []byte, seq uint32, kind StripeKind, err error) {
	for {
		capsule, err := quicvarint.Read(s.r)
		if err != nil {
			return nil, 0, 0, err
		}
		length, err := quicvarint.Read(s.r)
		if err != nil {
			return nil, 0, 0, err
		}
		if length > MaxDatagramSize+8 {
			return nil, 0, 0, errFrame
		}
		n := int(length)
		switch capsule {
		case stripeCapsule:
			if n <= 4 || n-4 > len(scratch) {
				return nil, 0, 0, errFrame
			}
			var head [4]byte
			if _, err := io.ReadFull(s.r, head[:]); err != nil {
				return nil, 0, 0, err
			}
			_, err := io.ReadFull(s.r, scratch[:n-4])
			return scratch[:n-4], binary.BigEndian.Uint32(head[:]), StripeNumbered, err
		case stripeEndCapsule:
			if n == 0 {
				return nil, 0, StripeEnd, nil
			}
		case stripeHintCapsule:
			if n == 0 {
				return nil, 0, StripeHint, nil
			}
		case stripeNackCapsule:
			if n == 0 || n%4 != 0 || n > 4*stripeNackMax || n > len(scratch) {
				return nil, 0, 0, errFrame
			}
			_, err := io.ReadFull(s.r, scratch[:n])
			return scratch[:n], 0, StripeNack, err
		case uint64(datagramCapsule):
			id, err := s.r.ReadByte()
			if err != nil {
				return nil, 0, 0, err
			}
			if id == 0 && n > 1 && n-1 <= MaxDatagramSize && n-1 <= len(scratch) {
				_, err := io.ReadFull(s.r, scratch[:n-1])
				return scratch[:n-1], 0, StripePlain, err
			}
			n--
		}
		if _, err := s.r.Discard(n); err != nil {
			return nil, 0, 0, err
		}
	}
}

// ErrStripeClosed ends a Resequencer's Push after Close.
var ErrStripeClosed = errors.New("Cuven stripe: closed")

// ResequencerStats count what a Resequencer did.
type ResequencerStats struct {
	// InOrder arrived as the next expected; Held waited for an earlier one; Skipped numbers were given up on (hole
	// timeout or a full buffer); Late arrived after being skipped and were delivered out of order; Duplicates were
	// dropped (with repair: the copy that lost the race); Nacked numbers were asked for again.
	InOrder, Held, Skipped, Late, Duplicates, Nacked uint64
	// MaxHeldBytes is the high-water mark of held envelopes.
	MaxHeldBytes int
}

// Resequencer puts a striped session's envelopes back in the sender's order. emit is called for each envelope in
// order, one call at a time; it may block (the relay's session queue), which holds the members' readers back as a
// full queue holds one connection's reader back today.
type Resequencer struct {
	mu        sync.Mutex
	emit      func(envelope []byte)
	slots     [stripeWindow][]byte
	next      uint32
	held      int
	heldBytes int
	maxBytes  int
	timeout   time.Duration
	holeSince time.Time
	timer     *time.Timer
	closed    bool
	now       func() time.Time
	stats     ResequencerStats
	// skipped holds the numbers given up on that have not arrived since: only those are delivered late; any other
	// number below next is a copy of one already delivered.
	skipped map[uint32]struct{}

	// Repair (SetNack): nack is called with the numbers of holes older than nackDelay; top is the highest number
	// seen and mark what top was when the timer was armed, so only holes that old are asked for; asked holds when
	// each slot's number was last asked for.
	nack      func(seqs []uint32)
	nackDelay time.Duration
	nackTimer *time.Timer
	nackArmed bool
	top, mark uint32
	asked     [stripeWindow]int64
}

// NewResequencer returns a resequencer that expects sequence number 0 first.
func NewResequencer(emit func(envelope []byte), timeout time.Duration, maxBytes int) *Resequencer {
	r := &Resequencer{emit: emit, timeout: timeout, maxBytes: maxBytes, now: time.Now, skipped: map[uint32]struct{}{}}
	if timeout > 0 {
		r.timer = time.AfterFunc(time.Hour, r.expire)
		r.timer.Stop()
	}
	return r
}

// SetNack turns repair requests on: nack is called, without blocking, with the numbers of holes that lasted delay.
// Call it before the first Push.
func (r *Resequencer) SetNack(delay time.Duration, nack func(seqs []uint32)) {
	if delay <= 0 || nack == nil || r.timeout < 0 {
		return
	}
	r.nack, r.nackDelay = nack, delay
	r.nackTimer = time.AfterFunc(time.Hour, r.request)
	r.nackTimer.Stop()
}

// Push takes the envelope numbered seq; the resequencer owns envelope from here.
func (r *Resequencer) Push(seq uint32, envelope []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrStripeClosed
	}
	if r.timeout < 0 {
		r.stats.InOrder++
		r.emit(envelope)
		return nil
	}
	d := int32(seq - r.next)
	switch {
	case d < 0:
		if _, given := r.skipped[seq]; !given {
			r.stats.Duplicates++ // already delivered (the other copy of a repaired envelope)
			return nil
		}
		// Given up on earlier: deliver it now. The layers above tolerate it (WireGuard's replay window, and the
		// envelope codec's once StripeRelaxOrder was applied).
		delete(r.skipped, seq)
		r.stats.Late++
		r.emit(envelope)
		return nil
	case d == 0:
		r.stats.InOrder++
		r.emit(envelope)
		r.advance()
		r.drain()
	case d >= stripeWindow:
		// Beyond the window: release what is held, in order, and restart at seq.
		for r.held > 0 {
			r.skip()
		}
		r.stats.Skipped += uint64(seq - r.next)
		clear(r.asked[:])
		r.next = seq + 1
		r.emit(envelope)
	default:
		slot := &r.slots[seq%stripeWindow]
		if *slot != nil {
			r.stats.Duplicates++
			return nil
		}
		*slot = envelope
		r.stats.Held++
		r.held++
		r.heldBytes += len(envelope)
		r.stats.MaxHeldBytes = max(r.stats.MaxHeldBytes, r.heldBytes)
		if r.held == 1 || int32(seq-r.top) > 0 {
			r.top = seq
		}
		if r.held == 1 {
			r.holeSince = r.now()
			if r.timer != nil {
				r.timer.Reset(r.timeout)
			}
		}
		if r.nack != nil && !r.nackArmed {
			r.nackArmed, r.mark = true, r.top
			r.nackTimer.Reset(r.nackDelay)
		}
		for r.heldBytes > r.maxBytes {
			r.skip()
		}
	}
	return nil
}

// advance moves next past a number that was delivered or given up on. Called with r.mu held.
func (r *Resequencer) advance() {
	r.asked[r.next%stripeWindow] = 0
	r.next++
}

// drain delivers the held envelopes that follow next without a gap. Called with r.mu held.
func (r *Resequencer) drain() {
	for r.held > 0 {
		slot := &r.slots[r.next%stripeWindow]
		if *slot == nil {
			// Still a hole: the wait starts again for the new head.
			r.holeSince = r.now()
			if r.timer != nil {
				r.timer.Reset(r.timeout)
			}
			return
		}
		envelope := *slot
		*slot = nil
		r.held--
		r.heldBytes -= len(envelope)
		r.emit(envelope)
		r.advance()
	}
	if r.timer != nil {
		r.timer.Stop()
	}
}

// skip gives up on the numbers before the first held envelope and delivers from there. Called with r.mu held and
// at least one envelope held.
func (r *Resequencer) skip() {
	if len(r.skipped) > stripeWindow {
		clear(r.skipped) // numbers that never came (their connection died)
	}
	for r.slots[r.next%stripeWindow] == nil {
		r.skipped[r.next] = struct{}{}
		r.advance()
		r.stats.Skipped++
	}
	r.drain()
}

// expire is the hole timer.
func (r *Resequencer) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.held == 0 {
		return
	}
	if wait := r.timeout - r.now().Sub(r.holeSince); wait > 0 {
		r.timer.Reset(wait)
		return
	}
	r.skip()
}

// request is the repair timer: it asks for the numbers still missing below mark, the highest number seen when the
// timer was armed, so every hole it names is at least nackDelay old.
func (r *Resequencer) request() {
	r.mu.Lock()
	r.nackArmed = false
	if r.closed || r.held == 0 {
		r.mu.Unlock()
		return
	}
	now := r.now().UnixNano()
	var seqs []uint32
	for seq := r.next; int32(r.mark-seq) > 0 && len(seqs) < stripeNackMax; seq++ {
		i := seq % stripeWindow
		if r.slots[i] == nil && now-r.asked[i] >= int64(stripeRepairGap) {
			r.asked[i] = now
			seqs = append(seqs, seq)
		}
	}
	r.stats.Nacked += uint64(len(seqs))
	// Holes remain (those just asked for, or younger ones): look again after another delay.
	r.nackArmed, r.mark = true, r.top
	r.nackTimer.Reset(r.nackDelay)
	nack := r.nack
	r.mu.Unlock()
	if len(seqs) > 0 {
		nack(seqs)
	}
}

// Stats returns the counters.
func (r *Resequencer) Stats() ResequencerStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// Close drops what is held; later pushes fail.
func (r *Resequencer) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	if r.nackTimer != nil {
		r.nackTimer.Stop()
	}
	clear(r.slots[:])
	r.held, r.heldBytes = 0, 0
}

// StripeSender is the sending half of a striped session that both ends share: it numbers envelopes as the members'
// writers take them, keeps the last stripeRing of them for repair, and holds the control capsules (repair requests
// for the other side, repaired envelopes) that go out ahead of the queue.
type StripeSender struct {
	// wake wakes a writer for control work (the queue's Wake).
	wake func()
	// started is closed when the session begins to number (Begin): a second connection has joined.
	started chan struct{}
	begin   sync.Once

	mu      sync.Mutex
	seq     uint32
	ring    [stripeRing]stripeSent
	ctl     []stripeControl
	hinting bool // a hint capsule waits in ctl
	resent  uint64
	nacks   uint64
}

type stripeSent struct {
	seq      uint32
	envelope []byte
	origin   any
	repaired int64 // when it was last sent again (UnixNano)
}

type stripeControl struct {
	capsule []byte
	avoid   any // the member that must not carry it, while another may
	since   time.Time
	hint    bool
}

// NewStripeSender returns a sender whose control work wake announces.
func NewStripeSender(wake func()) *StripeSender {
	return &StripeSender{wake: wake, started: make(chan struct{})}
}

// Begin starts the numbering. Only the first connection's writer calls it, between two of its writes, so every
// plain capsule precedes every numbered one on that connection.
func (s *StripeSender) Begin() { s.begin.Do(func() { close(s.started) }) }

// Started is closed once the session numbers its envelopes; a joined connection's writer waits for it.
func (s *StripeSender) Started() <-chan struct{} { return s.started }

// Numbering reports whether Begin was called.
func (s *StripeSender) Numbering() bool {
	select {
	case <-s.started:
		return true
	default:
		return false
	}
}

// Number appends envelope to buf as the next numbered capsule and remembers it as carried by origin (a member).
// The caller keeps envelope unchanged afterwards.
func (s *StripeSender) Number(buf, envelope []byte, origin any) []byte {
	s.mu.Lock()
	seq := s.seq
	s.seq++
	s.ring[seq%stripeRing] = stripeSent{seq: seq, envelope: envelope, origin: origin}
	s.mu.Unlock()
	return AppendStripeCapsule(buf, seq, envelope)
}

// Repair handles a received repair request: the named envelopes still in the ring go out again, ahead of the
// queue, on a member other than the one that carried them.
func (s *StripeSender) Repair(payload []byte) {
	now := time.Now()
	queued := false
	s.mu.Lock()
	ParseStripeNack(payload, func(seq uint32) {
		sent := &s.ring[seq%stripeRing]
		if sent.envelope == nil || sent.seq != seq || now.UnixNano()-sent.repaired < int64(stripeRepairGap) ||
			len(s.ctl) >= 2*stripeNackMax {
			return
		}
		sent.repaired = now.UnixNano()
		s.ctl = append(s.ctl, stripeControl{capsule: AppendStripeCapsule(nil, seq, sent.envelope), avoid: sent.origin, since: now})
		s.resent++
		queued = true
	})
	s.mu.Unlock()
	if queued {
		s.wake()
	}
}

// Request queues a repair request for the other side.
func (s *StripeSender) Request(seqs []uint32) {
	s.mu.Lock()
	if len(s.ctl) < 2*stripeNackMax {
		s.ctl = append(s.ctl, stripeControl{capsule: AppendStripeNack(nil, seqs), since: time.Now()})
		s.nacks++
	}
	s.mu.Unlock()
	s.wake()
}

// Hint queues the relay's loss report for the client, unless one already waits.
func (s *StripeSender) Hint() {
	s.mu.Lock()
	if s.hinting || len(s.ctl) >= 2*stripeNackMax {
		s.mu.Unlock()
		return
	}
	s.hinting = true
	s.ctl = append(s.ctl, stripeControl{capsule: AppendStripeHint(nil), since: time.Now(), hint: true})
	s.mu.Unlock()
	s.wake()
}

// Pending reports whether control capsules wait that member may carry.
func (s *StripeSender) Pending(member any) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for i := range s.ctl {
		if s.ctl[i].eligible(member, now) {
			return true
		}
	}
	if len(s.ctl) > 0 {
		// Only capsules this member should not carry: another writer's turn, or this one's once they have waited.
		time.AfterFunc(stripeAvoid/4, s.wake)
	}
	return false
}

func (c *stripeControl) eligible(member any, now time.Time) bool {
	return c.avoid == nil || c.avoid != member || now.Sub(c.since) >= stripeAvoid
}

// Control appends to buf the control capsules member may carry and removes them.
func (s *StripeSender) Control(buf []byte, member any) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ctl) == 0 {
		return buf
	}
	now := time.Now()
	rest := s.ctl[:0]
	for i := range s.ctl {
		if s.ctl[i].eligible(member, now) {
			buf = append(buf, s.ctl[i].capsule...)
			if s.ctl[i].hint {
				s.hinting = false
			}
		} else {
			rest = append(rest, s.ctl[i])
		}
	}
	clear(s.ctl[len(rest):])
	s.ctl = rest
	return buf
}

// Counts returns how many envelopes were sent again and how many repair requests were queued.
func (s *StripeSender) Counts() (resent, nacks uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resent, s.nacks
}

// StripeRelaxOrder makes a TCP carrier's version 4 codec accept envelopes out of order within its window, as the
// HTTPS/3 carrier's does: a striped session's resequencer may release envelopes past a hole, and the ones it gave
// up on must still open when they arrive. Replays are still refused (the window). Version 3 keeps no order. Call it
// before the codec is used.
func (c *Codec) StripeRelaxOrder() {
	if c == nil {
		return
	}
	for _, s := range c.v4 {
		if s != nil {
			s.mu.Lock()
			s.strict = false
			s.mu.Unlock()
		}
	}
}
