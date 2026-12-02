package cuventransport

import (
	"net"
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
	// MirageStrict: a TCP connection whose ClientHello carries no valid token reaches a decoy-only server (no carrier,
	// no speed test, no routes); one with a valid token, replayed or not, reaches the relay. While an enrollment code
	// is open strict behaves as compat, so an app without Mirage can still enroll.
	MirageStrict
)

// miragePeekTimeout bounds how long a connection may take to send its ClientHello.
var miragePeekTimeout = decoyReadHeaderTimeout

// mirageRouter checks ClientHellos against the relay's keys and remembers which keys were seen with a valid token.
type mirageRouter struct {
	mode   MirageMode
	ring   *KeyRing
	routes RouteHandler
	now    func() time.Time
	// report, when set, is called (in its own goroutine) each time another relay key is first seen with a token.
	report func(MirageCoverage)

	mu       sync.Mutex
	table    *keyTable // the key table the verifier was built from
	verifier mirage.Verifier
	entries  []*keyEntry
	seen     map[*keyEntry]bool

	valid, invalid atomic.Uint64
}

func newMirageRouter(mode MirageMode, ring *KeyRing, routes RouteHandler) *mirageRouter {
	return &mirageRouter{mode: mode, ring: ring, routes: routes, now: time.Now, seen: make(map[*keyEntry]bool)}
}

// refreshLocked rebuilds the verifier when the key ring was replaced.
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
	m.verifier.SetKeys(keys)
	m.table, m.entries = table, entries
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
	entries := m.entries
	m.mu.Unlock()
	verdict := m.verifier.Verify(hello, m.now())
	if !verdict.Valid {
		m.invalid.Add(1)
		return false
	}
	m.valid.Add(1)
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
	for _, e := range m.entries {
		if m.seen[e] {
			covered++
		}
	}
	return MirageCoverage{Covered: covered, Keys: len(m.entries), Valid: m.valid.Load(), Invalid: m.invalid.Load()}
}

// enrollmentOpen reports whether an enrollment code is open (the routes hold a code).
func (m *mirageRouter) enrollmentOpen() bool {
	if m.routes == nil {
		return false
	}
	codes, ok := m.routes.(interface{ Len() int })
	// Routes that cannot tell are treated as open: strict then never locks a device out of enrollment.
	return !ok || codes.Len() > 0
}

// toDecoy decides one connection: true sends it to the decoy-only server.
func (m *mirageRouter) toDecoy(hello []byte, helloErr error) bool {
	valid := helloErr == nil && m.check(hello)
	if helloErr != nil {
		m.invalid.Add(1)
	}
	return m.mode == MirageStrict && !valid && !m.enrollmentOpen()
}

// mirageSplit reads each admitted connection's ClientHello and hands the connection, with what was read replayed, to
// the relay's listener or to the decoy-only listener.
type mirageSplit struct {
	inner   net.Listener
	router  *mirageRouter
	relay   *chanListener
	decoy   *chanListener
	closing sync.Once
}

func newMirageSplit(inner net.Listener, router *mirageRouter) *mirageSplit {
	s := &mirageSplit{inner: inner, router: router, relay: newChanListener(inner.Addr()), decoy: newChanListener(inner.Addr())}
	go s.run()
	return s
}

func (s *mirageSplit) run() {
	for {
		conn, err := s.inner.Accept()
		if err != nil {
			s.relay.fail(err)
			s.decoy.fail(err)
			return
		}
		go s.route(conn)
	}
}

func (s *mirageSplit) route(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(miragePeekTimeout))
	raw, hello, err := mirage.ReadClientHello(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if lc, ok := conn.(*limitConn); ok {
		lc.prefix = raw
	} else {
		conn = &limitConn{Conn: conn, prefix: raw}
	}
	// Whatever was read goes to the chosen server, which answers a malformed or non-TLS start exactly as it would
	// have without Mirage.
	target := s.relay
	if s.router.toDecoy(hello, err) {
		target = s.decoy
	}
	if !target.deliver(conn) {
		conn.Close()
	}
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
