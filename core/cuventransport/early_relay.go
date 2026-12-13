package cuventransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// 快速恢复连接 on the relay (DESIGN19 REL-1b, 实验性, off unless HTTPS3Options.EarlyData, the -early-data flag;
// protocol v2 in docs/roadmap/handoff/hs.md §REL-1b, model in core/pqpsk/model/rel1b-early.pv). Written by hs for
// edge. With it on, the HTTPS/3 listener accepts 0-RTT, and a CONNECT-UDP request sent in a client's 0-RTT data with
// the early bearer form (HTTPS3EarlyAuthorization) starts a session at once, with the early codec
// (NewHTTPS3EarlyCodec), so the probe is acknowledged with the handshake.
//
// Replay defences, all in memory and lost with a restart, which also loses every ticket:
//   - session ticket keys are random, held in memory only and rotated hourly (older ones decrypt for keyRetention);
//   - a ticket carries early data only within the window of its issue (TLS createdAt, relay clock), and only once
//     (its single-use ID is a hash of the sealed ticket; tickets carry no stamp, so their size is stock);
//   - a nonce is admitted once (the freshness cache, shared by every connection, insert-if-absent under a mutex).
//     A seen nonce, or a full cache, answers 425 and the client redoes the request in 1-RTT;
//   - the early form is accepted only on a connection whose 0-RTT the relay accepted; any other failure is the
//     decoy, as for a wrong key;
//   - before its handshake completes, an early session reads only its first envelope (the probe, answered by the
//     relay itself); later ones wait for the handshake, so no 0-RTT data reaches WireGuard; a handshake that never
//     completes is ended by the QUIC handshake timeout, which ends the session.
//
// The two caches are fixed rings of earlyCacheSize entries with a map: about 64 B per entry with the map's
// overhead, so about 2 MiB each at most. Entries are inserted in time order with one lifetime, so the oldest
// expires first; when the oldest has not expired yet the cache is full and refuses (fail closed: no 0-RTT).

const (
	// earlyWindow bounds a ticket's age for early data, and so how long a nonce must be remembered.
	earlyWindow = 10 * time.Minute
	// earlyCacheLifetime is how long the nonce and ticket caches keep an entry: twice earlyWindow, so every ticket
	// young enough for early data is still remembered, with a margin, whatever the timing (R4's review).
	earlyCacheLifetime = 2 * earlyWindow
	// earlyCacheSize bounds the nonces and the ticket IDs remembered (each): 32768 early connections per 10
	// minutes, about 55 per second (entries live 20 minutes: about 27 per second sustained), before early data is
	// refused.
	earlyCacheSize = 1 << 15
	// ticketKeyRotation is how often a new ticket key is made.
	ticketKeyRotation = time.Hour

	// Long-lived tickets (HTTPS3Options.EarlyWindow longer than earlyWindow; REL-1b, so 0-RTT works after a long
	// idle or a long tunnel): the nonce's first 8 bytes carry the client's clock (Unix milliseconds, under the
	// request's HMAC), and the relay admits a nonce only within earlyNonceSkew of its own clock. A nonce then needs
	// remembering only for earlyStampedLifetime, whatever the ticket's age, so the nonce cache holds minutes, not the
	// ticket window: earlyStampedCacheSize nonces per earlyStampedLifetime (about 220 early connections per second)
	// before 425. A nonce without a fresh clock gets 425 and the client redoes the request in 1-RTT.
	earlyNonceSkew        = 2 * time.Minute
	earlyStampedLifetime  = 2*earlyNonceSkew + time.Minute
	earlyStampedCacheSize = 1 << 16
	// DefaultEarlyWindow is the relay's default ticket age for early data with stamped nonces.
	DefaultEarlyWindow = 24 * time.Hour
)

// Tickets carry no stamp of their own (tlab: a 44-byte stamp made 0-RTT relays' tickets 203 B against stock
// quic-go's 164 B, a perfect classifier). The issue time is TLS's own createdAt, written with the relay's clock
// (Config.Time = clock: start plus monotonic time, so a wall-clock step cannot make an old ticket look young), and
// the single-use ID is a hash of the sealed ticket itself (each ticket seals a fresh resumption secret under a random
// nonce, so no two are alike). Only this process's keys open a ticket, so every ticket that opens is its own.

// earlyData is one relay process's 0-RTT state.
type earlyData struct {
	now func() time.Time
	// start anchors ticket stamps: a stamp is the monotonic time since start, so a wall-clock step (NTP, a VM
	// resume) can never make an old ticket look young. Stamps mean something only because the ticket keys die
	// with the process: never persist the keys or share them between relay instances (a load balancer in front of
	// several), or a stamp from another process would be read against this one's start.
	start time.Time

	// window is the ticket age admitted for early data; stamped requires clock-stamped nonces (window > earlyWindow).
	window  time.Duration
	stamped bool

	mu      sync.Mutex
	nonces  *onceCache[[EarlyNonceSize]byte]
	tickets *onceCache[[16]byte]
	keys    [][32]byte
	keyAt   []time.Time // when each key was made, newest first
	rotated time.Time
}

// clock is the relay's wall clock for tickets and nonces: the process's start plus monotonic time.
func (e *earlyData) clock() time.Time { return e.start.Add(e.now().Sub(e.start)) }

// keyRetention is how long a ticket key still decrypts: long enough for every ticket young enough for early data
// (window), and at least two rotations.
func (e *earlyData) keyRetention() time.Duration {
	return max(2*ticketKeyRotation, e.window+ticketKeyRotation)
}

func newEarlyData() *earlyData { return newEarlyDataWindow(0) }

// newEarlyDataWindow is newEarlyData admitting tickets up to window old; window at most earlyWindow (or 0) keeps
// the original rules (10 minutes, any nonce), a longer one needs clock-stamped nonces.
func newEarlyDataWindow(window time.Duration) *earlyData {
	e := &earlyData{now: time.Now, start: time.Now(), window: earlyWindow}
	if window > earlyWindow {
		e.window, e.stamped = window, true
		e.nonces = newOnceCache[[EarlyNonceSize]byte](earlyStampedCacheSize)
		e.nonces.lifetime = earlyStampedLifetime
		e.tickets = newOnceCache[[16]byte](earlyCacheSize)
		e.tickets.lifetime = 2 * window
		return e
	}
	e.nonces = newOnceCache[[EarlyNonceSize]byte](earlyCacheSize)
	e.tickets = newOnceCache[[16]byte](earlyCacheSize)
	return e
}

// configure sets cfg's session ticket keys (random, in memory) and ticket hooks, before http3.ConfigureTLSConfig
// clones it. A configuration GetConfigForClient returns for a connection gets the same hooks; the hooks always
// encrypt and decrypt with cfg's keys, so every ticket is the relay's whatever configuration served it.
func (e *earlyData) configure(cfg *tls.Config) error {
	if err := e.rotate(cfg); err != nil {
		return err
	}
	cfg.Time = e.clock
	wrap := func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
		if err := e.rotate(cfg); err != nil {
			return nil, err
		}
		return cfg.EncryptTicket(cs, ss)
	}
	// unwrap admits a ticket for early data only when the ClientHello offered early data (offersEarly): a plain
	// resumption, or an identity that the binder check will refuse in a hello without early_data, burns no ticket ID.
	unwrapFor := func(offersEarly bool) func([]byte, tls.ConnectionState) (*tls.SessionState, error) {
		return func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
			_ = e.rotate(cfg) // keys rotate on an idle relay too
			ss, err := cfg.DecryptTicket(identity, cs)
			if err != nil || ss == nil {
				return ss, err
			}
			if ss.EarlyData && (!offersEarly || !e.admitTicket(ss, identity)) {
				ss.EarlyData = false // it still resumes, without 0-RTT
			}
			return ss, nil
		}
	}
	cfg.WrapSession, cfg.UnwrapSession = wrap, unwrapFor(true)
	// Every connection gets its own configuration, whose unwrap knows whether its ClientHello offered early data
	// (quic-go calls GetConfigForClient for each connection). A GetConfigForClient already set still chooses the
	// configuration; the hooks are added to a copy of it.
	gfc := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		conf := cfg
		if gfc != nil {
			c, err := gfc(hello)
			if c == nil || err != nil {
				return c, err
			}
			conf = c
		}
		conf = conf.Clone()
		conf.GetConfigForClient = nil
		conf.Time = e.clock // createdAt, read back by admitTicket
		conf.WrapSession = wrap
		conf.UnwrapSession = unwrapFor(slices.Contains(hello.Extensions, extensionEarlyData))
		return conf, nil
	}
	return nil
}

// extensionEarlyData is TLS's early_data extension (RFC 8446).
const extensionEarlyData = 42

// rotate makes a new ticket key every ticketKeyRotation, keeping older ones for decryption for keyRetention, so a
// ticket stays usable for its whole early-data window (a 24 h -early-window needs about 25 keys; 2 h of keys silently
// cut it to 2 h). No key outlives keyRetention, even on an idle relay.
func (e *earlyData) rotate(cfg *tls.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if len(e.keys) != 0 && now.Sub(e.rotated) < ticketKeyRotation && !now.Before(e.rotated) {
		return nil
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	keys, at := [][32]byte{key}, []time.Time{now}
	retention := e.keyRetention()
	for i, k := range e.keys {
		if age := now.Sub(e.keyAt[i]); age >= 0 && age < retention {
			keys, at = append(keys, k), append(at, e.keyAt[i])
		}
	}
	clear(e.keys)
	e.keys, e.keyAt, e.rotated = keys, at, now
	cfg.SetSessionTicketKeys(keys)
	return nil
}

// admitTicket reports whether a ticket (its state ss and sealed identity) may carry early data: issued at most
// window ago by the relay's clock (TLS's createdAt) and not admitted before. It is then remembered.
func (e *earlyData) admitTicket(ss *tls.SessionState, identity []byte) bool {
	b, err := ss.Bytes()
	if err != nil || len(b) < 13 { // version (2), type (1), cipher suite (2), createdAt (8, Unix seconds)
		return false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(b[5:13])), 0)
	sum := sha256.Sum256(identity)
	var id [16]byte
	copy(id[:], sum[:])
	return e.admitTicketAt(issued, id)
}

// admitTicketAt is admitTicket for a ticket issued at issued (whole seconds) with single-use ID id.
func (e *earlyData) admitTicketAt(issued time.Time, id [16]byte) bool {
	now := e.now()
	// createdAt is truncated to the second, so a ticket issued this second may look up to a second old, never younger.
	if age := e.clock().Sub(issued); age < 0 || age > e.window {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch e.tickets.admitOrFull(id, now) {
	case onceFresh:
		return true
	case onceFull:
		// The single-use ticket set is defence in depth: replay protection rests on the nonce cache, which only
		// key holders can fill (the bearer is verified first). Anyone can fill this one with resumptions, so a
		// full set admits the ticket rather than turning 0-RTT off for everyone (edge's review), and is counted.
		earlyTicketCacheFull.Add(1)
		return true
	default:
		return false
	}
}

// admitNonce reports whether an early request's nonce is fresh, and remembers it.
func (e *earlyData) admitNonce(nonce [EarlyNonceSize]byte) bool {
	now := e.now()
	if e.stamped {
		// The relay's clock as the process's start plus monotonic time: a wall-clock step cannot reopen a nonce.
		wall := e.clock()
		sent := time.UnixMilli(int64(binary.BigEndian.Uint64(nonce[:8])))
		if d := wall.Sub(sent); d > earlyNonceSkew || d < -earlyNonceSkew {
			return false
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nonces.admit(nonce, now)
}

// onceCache admits each key once within earlyCacheLifetime: a fixed ring in insertion order and a map. Not safe for
// concurrent use (earlyData's mutex guards it).
type onceCache[K comparable] struct {
	// lifetime is how long an entry is kept; 0 is earlyCacheLifetime.
	lifetime time.Duration
	ring     []onceEntry[K]
	head     int // the oldest entry
	n        int
	size     int // the most entries kept: ring grows to it as entries arrive (it starts small)
	seen     map[K]struct{}
}

type onceEntry[K comparable] struct {
	key K
	at  time.Time
}

// newOnceCache keeps up to size entries. Its memory grows with the entries kept, not with size: a relay that
// sees few early connections keeps a small cache (a cache sized up front was about 6 MB of a relay's heap).
func newOnceCache[K comparable](size int) *onceCache[K] {
	return &onceCache[K]{ring: make([]onceEntry[K], min(size, onceCacheStart)), size: size, seen: make(map[K]struct{})}
}

// onceCacheStart is a new cache's ring.
const onceCacheStart = 64

// grow doubles a full ring, up to size, keeping the entries oldest first.
func (c *onceCache[K]) grow() {
	ring := make([]onceEntry[K], min(c.size, 2*len(c.ring)))
	for i := range c.n {
		ring[i] = c.ring[(c.head+i)%len(c.ring)]
	}
	c.ring, c.head = ring, 0
}

type onceResult int

const (
	onceFresh onceResult = iota
	onceSeen
	onceFull
)

// admit inserts key at now unless it is present. Expired entries leave first; a cache still full refuses.
func (c *onceCache[K]) admit(key K, now time.Time) bool { return c.admitOrFull(key, now) == onceFresh }

// admitOrFull is admit, telling a key seen before from a full cache.
func (c *onceCache[K]) admitOrFull(key K, now time.Time) onceResult {
	lifetime := c.lifetime
	if lifetime == 0 {
		lifetime = earlyCacheLifetime
	}
	for c.n > 0 {
		oldest := c.ring[c.head]
		if now.Sub(oldest.at) <= lifetime { // monotonic: a wall-clock step never expires an entry early
			break
		}
		delete(c.seen, oldest.key)
		c.ring[c.head] = onceEntry[K]{}
		c.head = (c.head + 1) % len(c.ring)
		c.n--
	}
	if _, ok := c.seen[key]; ok {
		return onceSeen
	}
	if c.n == len(c.ring) && len(c.ring) < c.size {
		c.grow()
	}
	if c.n == len(c.ring) {
		return onceFull
	}
	c.ring[(c.head+c.n)%len(c.ring)] = onceEntry[K]{key: key, at: now}
	c.n++
	c.seen[key] = struct{}{}
	return onceFresh
}

// earlyGate holds an early session's envelopes before its QUIC handshake completes: the first one (the client's
// probe, answered by the relay itself) is read at once, and every later one waits for the handshake, so nothing that
// arrived as replayable 0-RTT data reaches WireGuard. A nil gate holds nothing.
type earlyGate struct {
	conn  *quic.Conn
	codec *Codec // the session's, to see the first envelope's kind
	first atomic.Bool
	// initiation (HTTPS3Options.EarlyInitiation) lets one WireGuard handshake initiation through before the
	// handshake, right behind the probe: the request's nonce was admitted once (admitNonce), so this flight opens
	// this session only once per relay process, and WireGuard refuses a repeated initiation by its timestamp.
	initiation bool
	passed     atomic.Bool
}

// wireGuardInitiationSize is a WireGuard handshake initiation's length; its first four bytes are type 1 (LE).
const wireGuardInitiationSize = 148

func isWireGuardInitiation(p []byte) bool {
	return len(p) == wireGuardInitiationSize && p[0] == 1 && p[1] == 0 && p[2] == 0 && p[3] == 0
}

// admit reports, possibly after waiting for the handshake, whether envelope may be read; false: ctx ended or the
// connection closed first. Before the handshake completes only the first envelope may pass, and only if it is the
// probe (R4): a first envelope of any other kind (Data: a WireGuard message) waits like the rest.
func (g *earlyGate) admit(ctx context.Context, envelope []byte) bool {
	if g == nil {
		return true
	}
	select {
	case <-g.conn.HandshakeComplete():
		return true
	default:
	}
	if g.first.CompareAndSwap(false, true) {
		if kind, _, err := g.codec.Open(ClientToServer, envelope); err == nil && kind == Probe {
			return true
		}
	} else if g.initiation && !g.passed.Load() {
		if kind, payload, err := g.codec.Open(ClientToServer, envelope); err == nil && kind == Data &&
			isWireGuardInitiation(payload) && g.passed.CompareAndSwap(false, true) {
			earlyInitiations.Add(1)
			return true
		}
	}
	select {
	case <-g.conn.HandshakeComplete():
		return true
	case <-ctx.Done():
		return false
	case <-g.conn.Context().Done():
		return false
	}
}

// earlySessions and earlyTooEarly count, process-wide, the early requests that started a session and those
// answered 425 (a seen nonce, a full cache, or no room). The operator counters (PROBE-E, counters.go) count an early
// session in carrier_sessions once its handshake completes, and a 425 in carrier_too_early (never carrier_refused,
// which a replayed flight could drive).
var earlySessions, earlyTooEarly atomic.Int64

// earlyTicketCacheFull counts tickets admitted for early data while the single-use ticket set was full.
var earlyTicketCacheFull atomic.Int64

// earlyInitiations counts WireGuard initiations forwarded before the handshake (HTTPS3Options.EarlyInitiation).
var earlyInitiations atomic.Int64

// withdrawDownlinkCC removes a downlink controller grant (as applyDownlinkCC does when the switch fails): an early
// session gets none in v1.
// withdraw takes bits back from a grant before the response.
func (h *relayHub) withdraw(granted grant, headers relayHeaders, bits NegSet) (grant, relayHeaders) {
	if granted.bits&bits == 0 {
		return granted, headers
	}
	granted.bits &^= bits
	headers.x = relayExtrasHeader(h.negotiation, granted.bits)
	return granted, headers
}

func (h *relayHub) withdrawDownlinkCC(granted grant, headers relayHeaders) (grant, relayHeaders) {
	if granted.bits&downlinkCC == 0 {
		return granted, headers
	}
	granted.bits &^= downlinkCC
	headers.x = relayExtrasHeader(h.negotiation, granted.bits)
	return granted, headers
}

// upgradeWhenConfirmed moves an early session's codec to the exporter-bound one (Codec.Upgrade) as soon as the
// QUIC handshake completes: at once when an envelope arrives after it (the codec's lazy upgrade), else from a
// goroutine. A handshake that never completes leaves the session to the handshake timeout. It must be called before
// the codec is shared.
func upgradeWhenConfirmed(ctx context.Context, conn *quic.Conn, key []byte, stream quic.StreamID, codec *Codec, v4 envelopeV4) {
	key = bytes.Clone(key)
	var once sync.Once
	var session *Codec
	build := func() *Codec {
		select {
		case <-conn.HandshakeComplete():
		default:
			return nil
		}
		once.Do(func() {
			s, err := v4.sessionCodec(key, TLSSessionFromQUIC(conn.ConnectionState()), stream)
			clear(key)
			if err != nil {
				_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeInternalError), "")
				return
			}
			s.now = codec.now
			session = s
		})
		return session
	}
	codec.upgrade.lazy = build
	go func() {
		select {
		case <-conn.HandshakeComplete():
		case <-ctx.Done():
			once.Do(func() { clear(key) }) // never built: the session ended first
			return
		}
		codec.upgrade.load()
	}()
}

// awaitHandshake holds a request that is not an -early-data CONNECT-UDP until its connection's handshake has
// completed, so no handler but that early session's acts on 0-RTT data that could be replayed; on a -rome-0rtt-only
// relay it also holds the verified early form (serveConnectUDP). It reports false when the
// connection or the request ended first. When the listener takes no 0-RTT (neither -early-data nor -rome-0rtt) it returns at once.
func (h *https3Relay) awaitHandshake(r *http.Request) bool {
	if !h.allow0RTT {
		return true
	}
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	if slot == nil || slot.earlyConn == nil {
		return true
	}
	select {
	case <-slot.earlyConn.HandshakeComplete():
		if r.TLS != nil && !r.TLS.HandshakeComplete {
			// http3 copied the state when the request arrived in 0-RTT; the handlers see it as it is now, so the
			// decoy proxy does not mark a request that waited for the handshake as early data (RFC 8470 §5.1).
			state := slot.earlyConn.ConnectionState().TLS
			r.TLS = &state
		}
		return true
	case <-r.Context().Done():
		return false
	}
}
