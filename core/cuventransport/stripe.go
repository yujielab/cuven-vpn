package cuventransport

import (
	"bufio"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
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
//   - The first connection is the carrier as today (its request, its bearer, its codec, its lease). Its request
//     carries "Cuven-Stripe: n=<wanted>"; a relay with striping on answers "Cuven-Stripe: n=<granted>". Relays
//     without it ignore the header and the carrier runs as before.
//   - Each further connection is a new TLS connection with the same hello, authorized by its own bearer as any
//     carrier request is, whose request carries "Cuven-Stripe: j=<token>": the session's stripe id and an HMAC, under
//     a secret both ends derive from the first connection's TLS exporter and the relay key, of the joining
//     connection's own exporter. A token is bound to both TLS connections: it proves the joiner holds the relay key
//     and the first connection's secrets, and it cannot be replayed on another connection. A joined connection adds
//     no session, no lease and no WireGuard socket: it only carries the first connection's envelopes.
//   - On every member, in both directions, an envelope travels as a capsule of type stripeCapsule: a 32-bit
//     sequence number, then the envelope. The sender numbers envelopes as its writers take them from the session's
//     one queue; the receiver puts them back in order (Resequencer). Plain DATAGRAM capsules stay valid and are
//     delivered at once (the request flight's coalesced initiation).
//   - The scheduler is the pull of the writers: each member has one writer that takes a small batch from the shared
//     queue whenever its connection accepts more. A member whose kernel is in loss recovery does not come back for
//     more, so the others carry on (work conserving); TCP_NOTSENT_LOWAT keeps what a stalled member holds small.
const (
	// StripeHeader is the request and response header of striping.
	StripeHeader = "Cuven-Stripe"
	// StripeMaxMembers bounds the connections of one striped session.
	StripeMaxMembers = 16
	// stripeCapsule is the capsule type of a numbered envelope. It only exists inside TLS.
	stripeCapsule = 0x3c
	// StripeBatch bounds what one writer takes from the queue per write while the session has several members: a
	// few envelopes, so that little is committed to a connection that then stalls.
	StripeBatch = 4 << 10
	// StripeSoloBatch is the same while the session has one member: the plain carrier's coalescing.
	StripeSoloBatch = 16 << 10
	// stripeWindow is the resequencer's reach in envelopes (a power of two).
	stripeWindow = 4096
)

// Stripe tuning, read when a session starts (lab switches; the defaults are the measured choice).
var (
	// StripeHoleTimeout is how long the resequencer holds later envelopes back for a missing one before it
	// releases them. TCP delivers every envelope unless its connection dies, so a hole is a member in loss
	// recovery; the timeout bounds the wait when the member is dead or crawling.
	StripeHoleTimeout = 1500 * time.Millisecond
	// StripeHoldBytes bounds the envelopes a resequencer holds (client and relay; the client's Network Extension
	// has about 50 MB in all).
	StripeHoldBytes = 1 << 20
)

// StripeRequest is the first connection's header value asking for n members; StripeGrant parses either side's
// "n=" value (0 when absent or invalid).
func StripeRequest(n int) string { return "n=" + strconv.Itoa(n) }

func StripeGrant(value string) int {
	v, ok := strings.CutPrefix(strings.TrimSpace(value), "n=")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 2 || n > StripeMaxMembers {
		return 0
	}
	return n
}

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

// JoinHeader is the header value of a joining connection's request.
func (k StripeKey) JoinHeader(joiner TLSSession) (string, error) {
	mac, err := k.mac(joiner)
	if err != nil {
		return "", err
	}
	return "j=" + base64.RawURLEncoding.EncodeToString(append(k.ID[:len(k.ID):len(k.ID)], mac...)), nil
}

// parseStripeJoin splits a joining request's header value into the stripe id and the MAC.
func parseStripeJoin(value string) (id [16]byte, mac []byte, ok bool) {
	v, found := strings.CutPrefix(strings.TrimSpace(value), "j=")
	if !found {
		return id, nil, false
	}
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

// StripeReader reads a member's capsules.
type StripeReader struct{ r *bufio.Reader }

// NewStripeReader reads capsules from r.
func NewStripeReader(r io.Reader) *StripeReader {
	return &StripeReader{r: bufio.NewReaderSize(r, capsuleReadBuffer)}
}

// Next reads the next envelope into scratch (at least MaxDatagramSize long): a numbered one with its sequence
// number, or a plain DATAGRAM capsule's (numbered false). Other capsules are skipped.
func (s *StripeReader) Next(scratch []byte) (envelope []byte, seq uint32, numbered bool, err error) {
	for {
		kind, err := quicvarint.Read(s.r)
		if err != nil {
			return nil, 0, false, err
		}
		length, err := quicvarint.Read(s.r)
		if err != nil {
			return nil, 0, false, err
		}
		if length > MaxDatagramSize+8 {
			return nil, 0, false, errFrame
		}
		n := int(length)
		switch kind {
		case stripeCapsule:
			if n <= 4 || n-4 > len(scratch) {
				return nil, 0, false, errFrame
			}
			var head [4]byte
			if _, err := io.ReadFull(s.r, head[:]); err != nil {
				return nil, 0, false, err
			}
			_, err := io.ReadFull(s.r, scratch[:n-4])
			return scratch[:n-4], binary.BigEndian.Uint32(head[:]), true, err
		case uint64(datagramCapsule):
			id, err := s.r.ReadByte()
			if err != nil {
				return nil, 0, false, err
			}
			if id == 0 && n > 1 && n-1 <= MaxDatagramSize && n-1 <= len(scratch) {
				_, err := io.ReadFull(s.r, scratch[:n-1])
				return scratch[:n-1], 0, false, err
			}
			n--
		}
		if _, err := s.r.Discard(n); err != nil {
			return nil, 0, false, err
		}
	}
}

// ErrStripeClosed ends a Resequencer's Push after Close.
var ErrStripeClosed = errors.New("Cuven stripe: closed")

// ResequencerStats count what a Resequencer did.
type ResequencerStats struct {
	// InOrder arrived as the next expected; Held waited for an earlier one; Skipped numbers were given up on (hole
	// timeout or a full buffer); Late arrived after being skipped and were delivered out of order; Duplicates were
	// dropped.
	InOrder, Held, Skipped, Late, Duplicates uint64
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
}

// NewResequencer returns a resequencer that expects sequence number 0 first.
func NewResequencer(emit func(envelope []byte), timeout time.Duration, maxBytes int) *Resequencer {
	r := &Resequencer{emit: emit, timeout: timeout, maxBytes: maxBytes, now: time.Now}
	if timeout > 0 {
		r.timer = time.AfterFunc(time.Hour, r.expire)
		r.timer.Stop()
	}
	return r
}

// Push takes the envelope numbered seq; the resequencer owns envelope from here.
func (r *Resequencer) Push(seq uint32, envelope []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrStripeClosed
	}
	d := int32(seq - r.next)
	switch {
	case d < 0:
		// Given up on earlier: deliver it now. The layers above tolerate it (WireGuard's replay window; a strict
		// envelope v4 state drops it as a replay, which the inner flow sees as one loss).
		r.stats.Late++
		r.emit(envelope)
		return nil
	case d == 0:
		r.stats.InOrder++
		r.emit(envelope)
		r.next++
		r.drain()
	case d >= stripeWindow:
		// Beyond the window: release what is held, in order, and restart at seq.
		for r.held > 0 {
			r.skip()
		}
		r.stats.Skipped += uint64(seq - r.next)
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
		if r.held == 1 {
			r.holeSince = r.now()
			if r.timer != nil {
				r.timer.Reset(r.timeout)
			}
		}
		for r.heldBytes > r.maxBytes {
			r.skip()
		}
	}
	return nil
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
		r.next++
	}
	if r.timer != nil {
		r.timer.Stop()
	}
}

// skip gives up on the numbers before the first held envelope and delivers from there. Called with r.mu held and
// at least one envelope held.
func (r *Resequencer) skip() {
	for r.slots[r.next%stripeWindow] == nil {
		r.next++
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
	clear(r.slots[:])
	r.held, r.heldBytes = 0, 0
}
