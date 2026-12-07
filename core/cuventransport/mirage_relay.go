package cuventransport

import (
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/mirage"
)

// MirageMode is the relay's Mirage mode (DESIGN14 P3, X4; EXP, an operator opt-in).
type MirageMode uint8

const (
	// MirageOff: no ClientHello is examined (today's relay).
	MirageOff MirageMode = iota
	// MirageCompat: every TCP connection's ClientHello is checked for a device token and counted, in memory, per
	// relay key; nothing is routed differently. It shows whether every key's devices send tokens.
	MirageCompat
	// MirageStrict: a TCP connection whose ClientHello carries no valid token reaches a decoy-only server, which has
	// no carrier and no speed test but keeps the enrollment routes (their paths are code-authenticated and anything
	// else gets the decoy), so an app without Mirage can always enroll and nothing a prober sees changes when a code
	// opens or closes; one with a valid token reaches the relay, once: a replayed token is routed as no token
	// (mirage_replay.go, DESIGN19 PROBE-A).
	MirageStrict
)

// miragePeekTimeout bounds how long a connection may take to send its ClientHello.
var miragePeekTimeout = decoyReadHeaderTimeout

// mirageRouter checks ClientHellos against the relay's keys and remembers which keys were seen with a valid token.
type mirageRouter struct {
	mode MirageMode
	ring *KeyRing
	now  func() time.Time
	// report, when set, is called (in its own goroutine) each time another relay key is first seen with a token.
	report func(MirageCoverage)

	mu    sync.Mutex
	table *keyTable // the key table the current snapshot was built from
	snap  *mirageSnapshot
	seen  map[*keyEntry]bool
	// tokens makes each token one-shot (PROBE-A).
	tokens *tokenCache
	// counters, when set, receives the operator counters (PROBE-E).
	counters *RelayCounters

	valid, invalid, replays atomic.Uint64
}

// newMirageRouter returns a router of mode over ring. tokens is the relay's one token cache (PROBE-A), shared by
// every router of the relay (the TCP port and the twin address), so a token seen on one address is a replay on the
// other.
func newMirageRouter(mode MirageMode, ring *KeyRing, tokens *tokenCache) *mirageRouter {
	return &mirageRouter{mode: mode, ring: ring, now: time.Now, seen: make(map[*keyEntry]bool), tokens: tokens}
}

// mirageSnapshot is a verifier with the key entries in the same order, so a verdict's index names the right entry
// even while a reload builds the next snapshot.
type mirageSnapshot struct {
	verifier mirage.Verifier
	entries  []*keyEntry
}

// refreshLocked rebuilds the snapshot when the key ring was replaced.
func (m *mirageRouter) refreshLocked() {
	table := m.ring.current()
	if table == m.table {
		return
	}
	keys := make([]*mirage.Key, 0, len(table.entries))
	entries := make([]*keyEntry, 0, len(table.entries))
	for _, entry := range table.entries {
		key, ok := entry.copyKey()
		if !ok {
			continue
		}
		k, err := mirage.NewKey(key)
		clear(key)
		if err != nil {
			continue
		}
		keys = append(keys, k)
		entries = append(entries, entry)
	}
	snap := &mirageSnapshot{entries: entries}
	snap.verifier.SetKeys(keys)
	m.table, m.snap = table, snap
	// Forget keys that left the ring.
	present := make(map[*keyEntry]bool, len(entries))
	for _, e := range entries {
		present[e] = true
	}
	for e := range m.seen {
		if !present[e] {
			delete(m.seen, e)
		}
	}
}

// check reports whether hello carries a valid token of a relay key, and counts it.
func (m *mirageRouter) check(hello []byte) bool {
	m.mu.Lock()
	m.refreshLocked()
	snap := m.snap
	m.mu.Unlock()
	// One clock for the token and its cache entry: the wall clock alone (Round(0) drops the monotonic reading).
	// Tokens verify on wall-clock minutes; a cache expiring on monotonic time would forget a hello while a backward
	// wall-clock step makes its token valid again, and let its replay through (R2's probe).
	now := m.now().Round(0)
	verdict := snap.verifier.Verify(hello, now)
	entries := snap.entries
	if !verdict.Valid {
		m.invalid.Add(1)
		m.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.MirageMisses })
		return false
	}
	if random, _, err := mirage.Digest(hello); err != nil || !m.tokens.first(random, now) {
		m.replays.Add(1)
		m.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.MirageReplays })
		return false
	}
	m.valid.Add(1)
	m.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.MirageValid })
	if verdict.Key < len(entries) {
		m.mu.Lock()
		first := !m.seen[entries[verdict.Key]]
		m.seen[entries[verdict.Key]] = true
		m.mu.Unlock()
		if first && m.report != nil {
			go m.report(m.coverage())
		}
	}
	return true
}

// MirageCoverage is what compat mode has learnt since the relay started, in memory only: how many of the current
// relay keys were seen with a valid token, and how many hellos were valid and invalid.
type MirageCoverage struct {
	Covered, Keys  int
	Valid, Invalid uint64
}

func (m *mirageRouter) coverage() MirageCoverage {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshLocked()
	covered := 0
	for _, e := range m.snap.entries {
		if m.seen[e] {
			covered++
		}
	}
	return MirageCoverage{Covered: covered, Keys: len(m.snap.entries), Valid: m.valid.Load(), Invalid: m.invalid.Load()}
}

// toDecoy decides one connection: true sends it to the decoy-only server.
func (m *mirageRouter) toDecoy(hello []byte, helloErr error) bool {
	valid := helloErr == nil && m.check(hello)
	if helloErr != nil {
		m.invalid.Add(1)
		m.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.MirageMisses })
	}
	return m.mode == MirageStrict && !valid
}

// mirageSplit reads each admitted connection's ClientHello and hands the connection, with what was read replayed, to
// the relay's listener or to the decoy-only listener.
type mirageSplit struct {
	inner  net.Listener
	router *mirageRouter
	relay  *chanListener
	decoy  *chanListener
	// twin, when set (shape T, twin.go, or the Mirage origin of the relay's TCP port), takes every connection that
	// is not routed to the relay instead of the decoy listener, while it is active.
	twin    *twinRoute
	closing sync.Once
}

// newMirageSplit starts splitting inner; twin may be nil. Every field is set before the accept loop starts.
func newMirageSplit(inner net.Listener, router *mirageRouter, twin *twinRoute) *mirageSplit {
	s := &mirageSplit{inner: inner, router: router, relay: newChanListener(inner.Addr()), decoy: newChanListener(inner.Addr()),
		twin: twin}
	go s.run()
	return s
}

func (s *mirageSplit) run() {
	var backoff time.Duration
	for {
		conn, err := s.inner.Accept()
		if err != nil {
			// A temporary error (EMFILE, ENFILE) is waited out, as http.Server does, instead of ending the port.
			if ne, ok := err.(net.Error); ok && ne.Temporary() { //nolint:staticcheck // http.Server's own test
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				select {
				case <-time.After(backoff):
					continue
				case <-s.relay.done:
					return
				}
			}
			s.relay.fail(err)
			s.decoy.fail(err)
			return
		}
		backoff = 0
		go s.route(conn)
	}
}

func (s *mirageSplit) route(conn net.Conn) {
	budget := time.Now().Add(miragePeekTimeout)
	_ = conn.SetReadDeadline(budget)
	// With an origin (shape T, or the Mirage origin), the origin is dialled now, while the hello is read
	// (origin_dial.go): its own timeouts run from the moment the visitor connected.
	var dial *originDial
	if s.twin != nil {
		dial = s.twin.dial(conn)
	}
	peek := &greedyReader{r: conn}
	_, hello, err := mirage.ReadClientHello(peek)
	raw := peek.buf
	if dial != nil {
		dial.peeked()
	}
	_ = conn.SetReadDeadline(time.Time{})
	lc, ok := conn.(*limitConn)
	if !ok {
		lc = &limitConn{Conn: conn}
		conn = lc
	}
	lc.prefix = raw
	// The peek spent part of the handshake's time: the server's TLS handshake deadline may not end later than the
	// peek's, so a silent or slow client is closed when it would have been without Mirage.
	lc.deadlineCap = budget
	// Whatever was read goes to the chosen server, which answers a malformed or non-TLS start exactly as it would
	// have without Mirage.
	target := s.relay
	if s.router.toDecoy(hello, err) && !(s.twin != nil && err == nil && s.twin.relayHello(hello)) {
		if s.twin != nil && (dial != nil || s.twin.active()) {
			lc.deadlineCap = time.Time{}
			s.twin.splice(conn, dial)
			return
		}
		target = s.decoy
	}
	dial.discard()
	if !target.deliver(conn) {
		conn.Close()
	}
}

// greedyReader reads as much as the connection has (up to its buffer) on each read and keeps it all: what the peek
// read is replayed as one prefix, so the server behind it (the relay, the decoy-only server or an origin) reads the
// client's bytes in the same chunks as without the peek. Reading only what the hello parser asks for would split a
// garbage first flight into the parser's 5 bytes and the rest, and an origin that closes after the 5 bytes would
// then reset the connection where, reached directly, it ends it with a FIN (DESIGN19 PROBE-1).
type greedyReader struct {
	r   io.Reader
	buf []byte // every byte read
	off int    // how much of buf has been returned
}

// greedyChunk is how much greedyReader asks for when its buffer is drained: one TLS record and its header.
const greedyChunk = 5 + 1<<14

func (g *greedyReader) Read(p []byte) (int, error) {
	if g.off == len(g.buf) {
		g.buf = slices.Grow(g.buf, greedyChunk)
		n, err := g.r.Read(g.buf[len(g.buf) : len(g.buf)+greedyChunk])
		g.buf = g.buf[:len(g.buf)+n]
		if n == 0 {
			return 0, err
		}
	}
	n := copy(p, g.buf[g.off:])
	g.off += n
	return n, nil
}

func (s *mirageSplit) Close() error {
	var err error
	s.closing.Do(func() {
		err = s.inner.Close()
		s.relay.fail(net.ErrClosed)
		s.decoy.fail(net.ErrClosed)
	})
	return err
}

// chanListener is a net.Listener fed by mirageSplit.
type chanListener struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	err   error
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, l.err
	}
}

func (l *chanListener) deliver(conn net.Conn) bool {
	select {
	case l.conns <- conn:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) fail(err error) {
	l.once.Do(func() {
		if err == nil {
			err = net.ErrClosed
		}
		l.err = err
		close(l.done)
	})
}

func (l *chanListener) Close() error {
	l.fail(net.ErrClosed)
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
