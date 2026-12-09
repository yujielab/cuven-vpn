package cuventransport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxPeers      = 64
	maxRelayPeers        = 1024
	defaultMaxPeersPerIP = 16
	maxRelayKeys         = 32
	defaultPeerIdle      = time.Minute
)

// Tests shorten these.
var (
	// pqPendingTTL is how long an answered PQInit waits for the client's
	// first envelope under the new key.
	pqPendingTTL       = 10 * time.Second
	unconfirmedPeerTTL = 5 * time.Second
	// cookiePeerTTL keeps a session whose only answer was a cookie reply long
	// enough for WireGuard's MAC2 retry (REKEY_TIMEOUT 5 s plus up to 334 ms
	// of jitter plus a round trip) to arrive on it.
	cookiePeerTTL      = 7 * time.Second
	relaySweepInterval = time.Second
	// answeredWindow is the least time a session stays answered after
	// WireGuard last answered it: longer than the longest normal gap between
	// answers to an idle client, which sends keepalives (never answered) and
	// gets a handshake response only at rekeys (REJECT_AFTER_TIME 180 s plus
	// handshake retries).
	answeredWindow = 240 * time.Second
)

// sessionHandshakeLimit bounds the in-session WireGuard handshake messages
// (types 1 to 3) whose nonces a session adds to the shared freshness cache;
// above it they are forwarded unrecorded.
var sessionHandshakeLimit = sourceLimit{rate: 1, burst: 8}

// RelayConfig configures a relay listener. Key and Keys are merged; a raw UDP
// relay accepts up to 32 distinct keys and an HTTPS relay up to 256, so
// deployments can rotate or revoke them.
type RelayConfig struct {
	Key      []byte
	Keys     [][]byte
	Upstream netip.AddrPort
	// ExitAddresses are the host addresses the relay's own connections toward destinations leave from (TCP-TERM's
	// dials), at most one per family: the exit address of an entry/exit split (installer --exit-address), so
	// destinations and blocklists see it while clients connect to the entry address. A destination of a family
	// with none leaves from the default route's address.
	ExitAddresses []netip.Addr
	// EgressAllow exempts these prefixes from TCP-TERM's egress table (egress.go), for tests and the lab (a bulk
	// server on loopback). cmd/cuven-wg-relay never sets it: a deployed relay's egress is always the forward rules.
	EgressAllow []netip.Prefix
	// UDPTermEgress opens UDP-TERM's flows (udp_term.go; NEG utm); nil uses the default egress (TCP-TERM's policy,
	// per-session and global caps, a connected socket from ExitAddresses).
	UDPTermEgress UDPTermEgress
	MaxPeers      int
	// MaxPeersPerIP limits concurrent sessions per IPv4 address or IPv6 /64
	// that WireGuard has not confirmed; confirmed sessions are bounded by
	// MaxPeers alone, so devices behind one carrier-grade NAT address all
	// connect (PROBE-D). On raw UDP a session counts as confirmed while
	// WireGuard has answered it with a handshake response or transport data
	// within max(IdleTimeout, 240 s), longer than an idle client's rekey
	// cycle; cookie replies do not count. Zero selects 16.
	MaxPeersPerIP int
	IdleTimeout   time.Duration
	// Version selects the envelope version. Zero selects version 3. Versions
	// 1 and 2 exist only for raw UDP relays serving old clients.
	Version Version
	// KeyRing supplies the keys of an HTTPS relay; Key and Keys must then be empty. Without it an
	// HTTPS relay builds a ring from Key and Keys. Raw UDP relays must leave it nil.
	KeyRing *KeyRing
	// FlowDupCopies, when set, counts this relay's LOSSY-E copies (relay_dup.go), besides the process-wide count.
	FlowDupCopies *atomic.Uint64
	// MaxSessionsPerKey bounds concurrent carrier sessions per relay key. Zero
	// means unlimited. On HTTPS a new session closes the key's oldest. On raw
	// UDP a session never ends one WireGuard still answers: at the cap a
	// newcomer ends the key's oldest unanswered session, or waits over the cap
	// (only a never-answered newcomer holds the key's single over-cap slot; at
	// most MaxPeers/8 over-cap sessions in all) and, once WireGuard answers
	// it, takes the place of a key session WireGuard no longer answers (the
	// old socket of a device that moved) or of one that idled out. So even a
	// replay WireGuard genuinely answers (an envelope lost after the
	// observer's tap, or an injected copy that wins the race) ends no answered
	// session. Residual: a feed of the key's own captured envelopes can keep
	// taking the slot from an idle rebinding client; the displaced socket
	// closes, so WireGuard's answer to it is lost and the client waits for its
	// next handshake to be answered.
	// Also residual (R1): an envelope dropped by the trial-decryption limiter
	// never reaches open, so its nonce is not spent and it can be replayed
	// once; like any never-answered newcomer it ends no answered session.
	MaxSessionsPerKey int
	// Negotiation is what an HTTPS relay offers through WP-NEG. The zero
	// value offers nothing: the relay then answers a negotiating client with
	// "x=0000000000000000" and behaves exactly as before WP-NEG. Raw UDP
	// relays have no headers and must leave it zero.
	Negotiation Negotiation
}

// Negotiation is a relay's WP-NEG offer (ROADMAP16 §1.3).
type Negotiation struct {
	// Offer holds the positions the relay grants when a client asks for
	// them. Position 0 must be clear.
	Offer NegSet
	// EnvelopeV4 lists the carrier kinds an offered ev4 is granted on (ENVELOPE-V4: HTTPS/3 and TCP ship
	// separately).
	EnvelopeV4 EnvelopeV4Kinds
	// FECMaxSessions bounds the sessions holding LOSSY-1 codec memory at once (NegFEC; 0: MaxPeers/4, at least 1);
	// a session over it keeps its repairs off (FECRelayCounters.Capped).
	FECMaxSessions int
	// Extras returns the optional RelayXHeader items for one authorized
	// session that was granted granted (never empty: Extras is not called
	// for a session granted nothing). Its Present and Granted fields are
	// ignored, and items of positions not granted are dropped. Nil sends
	// only x. It runs concurrently for concurrent sessions. Extensions that
	// add items chain it: each calls the Extras it found and adds its own.
	Extras func(granted NegSet) RelayExtras
	// Routes wrap the relay's route handler, in order, for extensions that
	// serve routes of their own (WP-PQ's rotation route). Each returns a
	// handler that offers what it does not serve to next.
	Routes []func(ring *KeyRing, next RouteHandler) RouteHandler
	// Upstream, when set, replaces the relay's loopback WireGuard upstream
	// for every session: DESIGN15 I13 chain mode (WP-CHAIN, 实验性), where
	// each session gets its own carrier to the next relay (package
	// carrierdial). Read returns one WireGuard frame, Write sends one. A
	// failed dial or a closed connection ends the session: nothing reaches
	// any other upstream.
	Upstream func(ctx context.Context) (io.ReadWriteCloser, error)
	// ChainFrom is relay B's allowance for the relays that chain to it (DESIGN15 I13): an upstream relay A
	// carries every one of its clients' sessions with one relay key from one address, so those keys are exempt
	// from MaxSessionsPerKey and those addresses (their IPv4 address or IPv6 /64) from the TCP port's per-address
	// limits. The keys must also be among the relay's own keys.
	ChainFrom ChainAllowance
}

// ChainAllowance lists the upstream relays of chain mode.
type ChainAllowance struct {
	Keys  [][]byte
	Addrs []netip.Addr
}

// exemptKey reports whether key belongs to an upstream relay.
func (c ChainAllowance) exemptKey(key []byte) bool {
	for _, k := range c.Keys {
		if hmac.Equal(k, key) {
			return true
		}
	}
	return false
}

// exemptBucket reports whether an IP bucket (ipBucket) belongs to an upstream relay.
func (c ChainAllowance) exemptBucket(bucket netip.Addr) bool {
	for _, a := range c.Addrs {
		if ipBucket(a.Unmap()) == bucket {
			return true
		}
	}
	return false
}

// WrapRoutes applies n.Routes to next.
func (n Negotiation) WrapRoutes(ring *KeyRing, next RouteHandler) RouteHandler {
	for _, wrap := range n.Routes {
		next = wrap(ring, next)
	}
	return next
}

// IsZero reports whether n offers nothing.
func (n Negotiation) IsZero() bool {
	return n.Offer == 0 && n.Extras == nil && len(n.Routes) == 0 && n.Upstream == nil &&
		len(n.ChainFrom.Keys) == 0 && len(n.ChainFrom.Addrs) == 0
}

// applyRelayDefaults fills in and checks cfg. Without a KeyRing it returns
// the merged keys of a raw UDP relay (1 to 32); with one it skips key handling
// and returns nil, since the ring holds the keys and may hold none.
func applyRelayDefaults(cfg *RelayConfig) ([][]byte, error) {
	if !cfg.Upstream.Addr().Unmap().IsLoopback() || cfg.Upstream.Port() == 0 {
		return nil, errors.New("WireGuard upstream must be a loopback IP address with a nonzero port")
	}
	if cfg.MaxPeers == 0 {
		cfg.MaxPeers = defaultMaxPeers
	}
	if cfg.MaxPeers < 1 || cfg.MaxPeers > maxRelayPeers {
		return nil, errors.New("relay peer limit must be between 1 and 1024")
	}
	if cfg.MaxPeersPerIP == 0 {
		cfg.MaxPeersPerIP = defaultMaxPeersPerIP
	}
	if cfg.MaxPeersPerIP < 1 || cfg.MaxPeersPerIP > maxRelayPeers {
		return nil, errors.New("relay per-IP peer limit must be between 1 and 1024")
	}
	if cfg.MaxSessionsPerKey < 0 || cfg.MaxSessionsPerKey > maxRelayPeers {
		return nil, errors.New("relay sessions per key must be between 0 and 1024")
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = defaultPeerIdle
	}
	if cfg.IdleTimeout < time.Second {
		return nil, errors.New("relay peer idle timeout must be at least one second")
	}
	if cfg.Version == 0 {
		cfg.Version = Version3
	}
	if cfg.Negotiation.Offer&1 != 0 {
		return nil, errors.New("relay negotiation offer holds position 0")
	}
	if cfg.KeyRing != nil {
		if cfg.Key != nil || len(cfg.Keys) != 0 {
			return nil, errors.New("a relay with a key ring takes no other keys")
		}
		return nil, nil
	}
	keys, err := mergeKeys(cfg.Key, cfg.Keys, maxRelayKeys)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errKeySize
	}
	return keys, nil
}

// mergeKeys validates key and keys and returns copies of the distinct ones,
// at most limit.
func mergeKeys(key []byte, keys [][]byte, limit int) ([][]byte, error) {
	var merged [][]byte
	fail := func(err error) ([][]byte, error) {
		for _, key := range merged {
			clear(key)
		}
		return nil, err
	}
	for _, key := range append([][]byte{key}, keys...) {
		if key == nil {
			continue
		}
		if err := validateKey(key); err != nil {
			return fail(err)
		}
		duplicate := false
		for _, existing := range merged {
			duplicate = duplicate || bytes.Equal(existing, key)
		}
		if !duplicate {
			merged = append(merged, bytes.Clone(key))
		}
	}
	if len(merged) > limit {
		return fail(fmt.Errorf("relay accepts at most %d keys", limit))
	}
	return merged, nil
}

// ipBucket is the unit of per-IP limits: one IPv4 address or one IPv6 /64,
// since a single IPv6 subscriber usually controls a whole /64.
func ipBucket(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		prefix, err := addr.WithZone("").Prefix(64)
		if err == nil {
			return prefix.Addr()
		}
	}
	return addr
}

// Limits on the work a relay does for sources that have no session. The
// per-source levels scale with MaxPeersPerIP; see newUDPRelay.
const (
	// trialRate bounds trial decryptions of packets from addresses without
	// a session, in key trials per second for all sources together, so a
	// flood of junk cannot occupy the read loop that sessions share.
	trialRate = 50000
	// freshInsertRate and freshInsertBurst bound new nonces in the shared
	// freshness cache for all sources together. A generation lasts at most
	// freshNoncePeriod+freshNonceMaxHold, so the limit keeps the cache below
	// its capacity and a full cache cannot lock out every new client.
	freshInsertRate  = 128
	freshInsertBurst = 1024
)

// sessionProbeLimit bounds health probes from one confirmed session.
var sessionProbeLimit = sourceLimit{rate: 1, burst: 4}

// ServeRelay owns listener and forwards authenticated envelopes to a loopback
// WireGuard endpoint. Separate upstream sockets let WireGuard authenticate each
// source address change using its own packet counters and handshake timestamps.
//
// Version 3 Probes and every Data envelope that would create a session must
// carry a nonce the relay has not seen within the freshness window, so a
// recorded envelope cannot be replayed to confirm the relay or to occupy a
// session slot. Data for an existing session is only checked for freshness;
// WireGuard rejects replays inside its own window. WireGuard transport data
// that repeats a counter an existing session already carried is dropped when
// it arrives from another address. Probes from sessions that WireGuard has
// confirmed use a nonce pool of their own, and new nonces from other sources
// are rate-limited per address, per IPv4 /24 or IPv6 /48 and in total, so
// replayed traffic cannot fill the shared cache and lock out new clients.
//
// A packet from an address with a session is opened only with that session's
// key. Packets from other addresses are trial-decrypted with every key, at a
// limited rate per source and in total. A session stays unconfirmed until
// WireGuard answers it and is evicted after five seconds without an answer,
// or earlier when a new session needs its slot.
func ServeRelay(ctx context.Context, listener *net.UDPConn, cfg RelayConfig) error {
	if listener == nil {
		return errors.New("relay requires a bound UDP socket")
	}
	defer listener.Close()
	r, err := newUDPRelay(listener, cfg)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	defer r.close()
	return relayReadError(ctx, r.serve())
}

func newUDPRelay(listener *net.UDPConn, cfg RelayConfig) (*udpRelay, error) {
	if cfg.KeyRing != nil {
		return nil, errors.New("a raw UDP relay takes no key ring")
	}
	if !cfg.Negotiation.IsZero() {
		return nil, errors.New("a raw UDP relay has no headers to negotiate in and no chain upstream")
	}
	keys, err := applyRelayDefaults(&cfg)
	if err != nil {
		return nil, err
	}
	cfg.Key, cfg.Keys = nil, nil // The codecs hold the only copies the relay keeps.
	perIP := float64(cfg.MaxPeersPerIP)
	insertRate := max(1, perIP/4)
	r := &udpRelay{
		listener:      listener,
		batch:         newBatchConn(listener, true), // RelaySocketBatch (udpbatch.go)
		upstream:      net.UDPAddrFromAddrPort(cfg.Upstream),
		cfg:           cfg,
		peers:         make(map[netip.AddrPort]*relayPeer, cfg.MaxPeers),
		perIP:         make(map[netip.Addr]int),
		fresh:         newFreshnessCache(freshNonceCapacity),
		sessionProbes: newFreshnessCache(freshNonceCapacity),
		trials: newSourceLimiter(
			sourceLimit{rate: 8 * perIP, burst: 16 * perIP},
			sourceLimit{rate: 32 * perIP, burst: 64 * perIP},
			sourceLimit{rate: trialRate, burst: trialRate},
		),
		inserts: newSourceLimiter(
			sourceLimit{rate: insertRate, burst: 8 * perIP},
			sourceLimit{rate: 4 * insertRate, burst: 32 * perIP},
			sourceLimit{rate: freshInsertRate, burst: freshInsertBurst},
		),
		// Reply goroutines of evicted sessions exit as soon as their socket
		// closes. The extra room keeps eviction from waiting for them.
		workerSlots: make(chan struct{}, 2*cfg.MaxPeers),
	}
	for _, key := range keys {
		codec, err := NewCodecVersion(key, cfg.Version)
		clear(key)
		if err != nil {
			return nil, err
		}
		r.codecs = append(r.codecs, codec)
	}
	r.pq = make(map[netip.AddrPort]*pqPending)
	r.pqPerBucket = make(map[netip.Addr]int)
	if cfg.Version < Version3 {
		// Separate rings, so session data cannot push probe nonces out.
		r.legacyProbes = newReplayCache(replayCapacity)
		r.legacyData = newReplayCache(replayCapacity)
	}
	return r, nil
}

type udpRelay struct {
	listener *net.UDPConn
	// batch is the listener's socket batching (udpbatch.go); nil reads and writes one datagram per call.
	batch *batchConn
	// dirty are the sessions with upstream datagrams queued in this read batch; serve flushes them before it reads
	// the socket again.
	dirty []*relayPeer
	// queueUpstream is set by serve, which flushes dirty; other callers of handle get each datagram written at once.
	queueUpstream bool
	upstream      *net.UDPAddr
	cfg           RelayConfig
	codecs        []*Codec
	peers         map[netip.AddrPort]*relayPeer
	perIP         map[netip.Addr]int
	// overKey counts sessions admitted over MaxSessionsPerKey that have not
	// confirmed yet; at most MaxPeers/8 (at least 1).
	overKey int
	// fresh holds the nonces of Probes from addresses without a confirmed
	// session and of Data that would create a session. sessionProbes holds
	// those of Probes from confirmed sessions.
	fresh         *freshnessCache
	sessionProbes *freshnessCache
	trials        *sourceLimiter // Packets from addresses without a session.
	inserts       *sourceLimiter // New nonces in fresh.
	legacyProbes  *replayCache   // Version 1 and 2 only.
	legacyData    *replayCache   // Version 1 and 2 only.
	workerSlots   chan struct{}
	workers       sync.WaitGroup
	// pq holds the post-quantum exchanges (DESIGN15 I12a, pq_raw.go) answered
	// for addresses whose next envelopes use the new session key, at most
	// MaxPeers, each for pqPendingTTL. Memory only.
	pq map[netip.AddrPort]*pqPending
	// pqPerBucket counts the entries of pq per IPv4 address or IPv6 /64, at
	// most pqPendingPerBucket each, so one source cannot fill pq.
	pqPerBucket map[netip.Addr]int
}

// pqPendingPerBucket bounds the answered exchanges of one IP bucket. A client
// runs one at a time; a few devices may share an address.
const pqPendingPerBucket = 4

// pqPending is one answered PQInit.
type pqPending struct {
	parts   [2][]byte         // The PQInit's fragments as they arrive.
	round   uint8             // Bits of the fragments received since the last answer: one answer per round.
	init    [sha256.Size]byte // Digest of the PQInit payload; a retransmission gets the same ack.
	ack     []byte
	session *Codec
	static  *Codec
	expires time.Time
}

// close stops every session. The listener must already be closed or
// unused.
func (r *udpRelay) close() {
	r.listener.Close()
	for remote := range r.peers {
		r.remove(remote)
	}
	r.workers.Wait()
}

func (r *udpRelay) serve() error {
	reader := newUDPBatchReader(r.listener, r.batch, MaxDatagramSize+1, RelaySocketBatch.size(false))
	r.queueUpstream = true
	var cleartext [MaxDatagramSize]byte
	var nextSweep time.Time
	for {
		if !reader.pending() {
			r.flushUpstream()
		}
		now := time.Now()
		if !now.Before(nextSweep) {
			r.sweep(now)
			nextSweep = now.Add(relaySweepInterval)
			if err := r.listener.SetReadDeadline(nextSweep); err != nil {
				return err
			}
		}
		packet, remote, err := reader.next()
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				continue
			}
			return err
		}
		r.handle(time.Now(), remote, packet, cleartext[:0])
	}
}

// flushUpstream writes the upstream datagrams queued in this read batch.
func (r *udpRelay) flushUpstream() {
	for i, peer := range r.dirty {
		peer.dirty = false
		_ = peer.upw.flush()
		r.dirty[i] = nil
	}
	r.dirty = r.dirty[:0]
}

func (r *udpRelay) handle(now time.Time, remote netip.AddrPort, packet, dst []byte) {
	peer := r.peers[remote]
	if peer != nil && peer.closed.Load() {
		r.remove(remote)
		peer = nil
	}
	if peer != nil {
		r.handleSession(now, remote, peer, packet, dst)
		return
	}
	if r.handlePending(now, remote, packet, dst) {
		return
	}
	// Trial decryption costs one AEAD operation per key, so it is limited
	// before any key is tried.
	if !r.trials.allow(now, remote.Addr(), float64(len(r.codecs))) {
		return
	}
	codec, kind, payload, ok := r.open(dst, packet)
	if !ok || kind == Cover || kind == PQAck {
		// The raw carrier never negotiates cover: drop it before any
		// session state or nonce is touched.
		return
	}
	nonce := codec.nonce(packet)
	if kind == PQInit {
		r.respondPQ(now, remote, codec, payload, nonce)
		return
	}
	if kind == Probe {
		if r.legacyProbes != nil && !r.legacyProbes.add(nonce) {
			return
		}
		if r.sessionProbes.contains(now, nonce) || !r.insertFresh(now, remote, nonce) {
			return
		}
		r.acknowledge(codec, payload, remote)
		return
	}
	if kind != Data {
		// Only Data carries WireGuard messages to the upstream: every other
		// kind (Split and the kinds still reserved) is dropped by rule, not
		// because its payload happens not to read as a WireGuard message.
		return
	}
	if !isWireGuardFrame(payload) || r.replaysSession(payload) {
		return
	}
	if r.legacyData != nil && !r.legacyData.add(nonce) {
		return
	}
	if !r.canAdmit(now, remote, codec) {
		// A refused handshake initiation still spends its nonce, so it cannot
		// be replayed into a session once room frees; refused transport data
		// does not, so a full relay keeps the shared cache for probes and new
		// sessions (TestRelayDoesNotSpendNoncesWithoutRoom).
		if binary.LittleEndian.Uint32(payload[:4]) == 1 {
			r.insertFresh(now, remote, nonce)
		}
		return
	}
	if !r.insertFresh(now, remote, nonce) {
		return
	}
	if peer = r.admit(now, remote, codec, codec); peer != nil {
		r.forward(now, peer, payload)
	}
}

// handleSession handles a packet from the address of an existing session.
// A session keeps the key that created it, so no other key is tried.
func (r *udpRelay) handleSession(now time.Time, remote netip.AddrPort, peer *relayPeer, packet, dst []byte) {
	kind, payload, err := peer.codec.OpenTo(ClientToServer, dst, packet)
	if err != nil {
		r.handleSessionOther(now, remote, peer, packet, dst)
		return
	}
	if kind == Cover || kind == PQAck {
		return
	}
	nonce := peer.codec.nonce(packet)
	if kind == PQInit {
		if !peer.codec.PQSession() {
			r.respondPQ(now, remote, peer.codec, payload, nonce)
		}
		return
	}
	if kind == Probe {
		if r.legacyProbes != nil && !r.legacyProbes.add(nonce) {
			return
		}
		if peer.confirmed.Load() {
			// Only WireGuard peers can add to this pool, so health probes
			// keep working while other sources exhaust the shared cache.
			if r.fresh.contains(now, nonce) || peer.probes.fill(now, sessionProbeLimit) < 1 ||
				!r.sessionProbes.add(now, nonce) {
				return
			}
			peer.probes.tokens--
		} else if r.sessionProbes.contains(now, nonce) || !r.insertFresh(now, remote, nonce) {
			return
		}
		r.acknowledge(peer.codec, payload, remote)
		return
	}
	if kind != Data { // only Data reaches the upstream; see handle
		return
	}
	if !isWireGuardFrame(payload) {
		return
	}
	if r.legacyData != nil && !r.legacyData.add(nonce) {
		return
	}
	if binary.LittleEndian.Uint32(payload[:4]) != 4 {
		// A handshake message's envelope must not start a session from another
		// address: replaysSession covers transport data only. A session sends
		// a few per two minutes. Above that rate the message is still
		// forwarded, only not recorded, so spoofed old envelopes from the
		// session's address cannot drain the allowance and stop a rekey; the
		// add is best effort for the same reason (a full cache).
		if r.fresh.contains(now, nonce) {
			return
		}
		if peer.handshakes.fill(now, sessionHandshakeLimit) >= 1 {
			peer.handshakes.tokens--
			r.fresh.add(now, nonce)
		}
	}
	if peer.overKey && !now.Before(peer.nextSettle) {
		// At most once per sweep interval: settle scans every session.
		peer.nextSettle = now.Add(relaySweepInterval)
		r.settleOverKey(now, remote, peer)
	}
	r.forward(now, peer, payload)
}

// handleSessionOther handles a packet from a session's address that the
// session's codec cannot open: the first envelope under the key of an
// exchange answered since (the session moves to it) or, for a session on a
// post-quantum key, a PQInit under the static key it came from (a new
// exchange). Nothing else under the static key ends a post-quantum session:
// static envelopes are easy to replay from another address, so a client that
// restarts without the exchange is served once the session idles out.
func (r *udpRelay) handleSessionOther(now time.Time, remote netip.AddrPort, peer *relayPeer, packet, dst []byte) {
	if r.handlePending(now, remote, packet, dst) || peer.static == peer.codec ||
		!r.trials.allow(now, remote.Addr(), 1) {
		return
	}
	kind, payload, err := peer.static.OpenTo(ClientToServer, dst, packet)
	if err != nil {
		return
	}
	if kind == PQInit {
		r.respondPQ(now, remote, peer.static, payload, peer.static.nonce(packet))
		return
	}
	clear(payload[len(dst):])
}

// respondPQ takes one authentic PQInit fragment from remote, opened by
// static. Once both fragments are in, it answers with a PQAck under static
// and keeps the session codec for remote's next envelopes. A retransmitted
// PQInit (same payload) gets the same PQAck, so the client's keys match
// whichever copy arrives. Every fragment spends a fresh nonce within the
// source's insert rate; exchanges in progress are bounded by MaxPeers and per
// IP bucket, checked before any nonce or ML-KEM work.
func (r *udpRelay) respondPQ(now time.Time, remote netip.AddrPort, static *Codec, fragment, nonce []byte) {
	if len(fragment) != PQInitFragmentSize || fragment[0] > 1 {
		return
	}
	pending := r.pq[remote]
	bucket := ipBucket(remote.Addr())
	if pending == nil && (len(r.pq) >= r.cfg.MaxPeers || r.pqPerBucket[bucket] >= pqPendingPerBucket) {
		return
	}
	if r.sessionProbes.contains(now, nonce) || !r.insertFresh(now, remote, nonce) {
		return
	}
	if pending == nil {
		r.pqPerBucket[bucket]++
		pending = &pqPending{static: static, expires: now.Add(pqPendingTTL)}
		r.pq[remote] = pending
	} else if pending.static != static || !now.Before(pending.expires) {
		*pending = pqPending{static: static, expires: now.Add(pqPendingTTL)}
	}
	pending.parts[fragment[0]] = append(pending.parts[fragment[0]][:0], fragment[1:]...)
	pending.round |= 1 << fragment[0]
	if pending.round != 3 {
		return
	}
	pending.round = 0
	payload := append(append(make([]byte, 0, PQInitSize), pending.parts[0]...), pending.parts[1]...)
	digest := sha256.Sum256(payload)
	if pending.ack == nil || pending.init != digest {
		ack, session, err := RespondPQ(static, payload)
		if err != nil {
			return
		}
		pending.init, pending.ack, pending.session = digest, ack, session
		pending.expires = now.Add(pqPendingTTL)
	}
	// Unpadded, so the PQAck fits a 1232-byte path.
	if packet, err := static.SealLimit(ServerToClient, PQAck, pending.ack, PQAckWire); err == nil {
		_, _ = r.listener.WriteToUDPAddrPort(packet, remote)
	}
}

// dropPending forgets remote's answered exchange.
func (r *udpRelay) dropPending(remote netip.AddrPort) {
	if _, ok := r.pq[remote]; !ok {
		return
	}
	delete(r.pq, remote)
	bucket := ipBucket(remote.Addr())
	if r.pqPerBucket[bucket]--; r.pqPerBucket[bucket] <= 0 {
		delete(r.pqPerBucket, bucket)
	}
}

// handlePending opens packet with the session codec of remote's answered
// exchange, if any, and handles it: a probe is acknowledged, WireGuard data
// starts a session on the new key, replacing remote's session on the old
// one. It reports whether that codec opened the packet.
func (r *udpRelay) handlePending(now time.Time, remote netip.AddrPort, packet, dst []byte) bool {
	pending := r.pq[remote]
	if pending == nil || pending.session == nil {
		return false
	}
	if !now.Before(pending.expires) {
		r.dropPending(remote)
		return false
	}
	kind, payload, err := pending.session.OpenTo(ClientToServer, dst, packet)
	if err != nil {
		return false
	}
	nonce := pending.session.nonce(packet)
	switch {
	case kind == Probe:
		if !r.sessionProbes.contains(now, nonce) && r.insertFresh(now, remote, nonce) {
			r.acknowledge(pending.session, payload, remote)
		}
	case kind == Data && isWireGuardFrame(payload) && !r.replaysSession(payload):
		// The nonce is spent before the address's old session goes, so a
		// refused envelope ends nothing; removing that session frees its
		// slot for the new one.
		if !r.insertFresh(now, remote, nonce) {
			return true
		}
		if r.peers[remote] != nil {
			r.remove(remote)
		}
		if !r.canAdmit(now, remote, pending.static) {
			return true
		}
		r.dropPending(remote)
		if peer := r.admit(now, remote, pending.session, pending.static); peer != nil {
			r.forward(now, peer, payload)
		}
	}
	return true
}

// insertFresh records a new nonce in the shared freshness cache, within the
// rate limits of its source.
func (r *udpRelay) insertFresh(now time.Time, remote netip.AddrPort, nonce []byte) bool {
	return !r.fresh.contains(now, nonce) && r.inserts.allow(now, remote.Addr(), 1) && r.fresh.add(now, nonce)
}

func (r *udpRelay) acknowledge(codec *Codec, token []byte, remote netip.AddrPort) {
	// The policy sizes the ACK on its own, so it does not mirror the probe.
	if ack, err := codec.Seal(ServerToClient, ProbeAck, token); err == nil {
		_, _ = r.listener.WriteToUDPAddrPort(ack, remote)
	}
}

func (r *udpRelay) forward(now time.Time, peer *relayPeer, payload []byte) {
	peer.observe(payload)
	if err := peer.upw.write(payload); err == nil {
		peer.lastActive = now
		if !r.queueUpstream {
			_ = peer.upw.flush()
		} else if peer.upw.queued() && !peer.dirty {
			peer.dirty = true
			r.dirty = append(r.dirty, peer)
		}
	}
}

// replaysSession reports whether payload is WireGuard transport data that an
// existing session has already carried: a counter at or below the highest
// one seen for the same receiver index. A client that moves to a new address
// continues with higher counters, so only copies are dropped.
func (r *udpRelay) replaysSession(payload []byte) bool {
	index, counter, ok := transportHeader(payload)
	if !ok {
		return false
	}
	for _, peer := range r.peers {
		if peer.carried(index, counter) {
			return true
		}
	}
	return false
}

// open trial-decrypts packet with every key.
func (r *udpRelay) open(dst, packet []byte) (*Codec, Kind, []byte, bool) {
	for _, codec := range r.codecs {
		if kind, payload, err := codec.OpenTo(ClientToServer, dst, packet); err == nil {
			return codec, kind, payload, true
		}
	}
	return nil, 0, nil, false
}

// canAdmit reports whether admit can create a session for remote under the
// relay key static, without evicting anything, so a nonce is not spent on a
// session that cannot exist.
func (r *udpRelay) canAdmit(now time.Time, remote netip.AddrPort, static *Codec) bool {
	bucket := ipBucket(remote.Addr())
	if r.unconfirmedAtLimit(now, bucket) && !r.findUnconfirmed(now, bucket, true).IsValid() {
		return false
	}
	plan, _ := r.keyPlan(now, static)
	if plan == keyRefuse {
		return false
	}
	// At the key's cap a session of the key is ended (keyEvict) or the newcomer
	// waits over the cap (keyOver, bounded by MaxPeers/8), so MaxPeers does not
	// stop it.
	if len(r.peers) >= r.cfg.MaxPeers && plan == keyFree && !r.findUnconfirmed(now, bucket, false).IsValid() {
		return false
	}
	return len(r.workerSlots) < cap(r.workerSlots)
}

// keyAction is what admission does about MaxSessionsPerKey.
type keyAction int

const (
	keyFree   keyAction = iota // under the cap, or no cap
	keyEvict                   // at the cap: end the key's oldest unanswered session
	keyOver                    // at the cap, all answered: admit over it until the newcomer settles
	keyRefuse                  // at the cap, all answered, no room over it
)

// keyPlan decides the per-key step for a new session of the relay key static,
// and returns the session that step ends, from the same scan: the key's oldest
// unanswered session for keyEvict, or for keyOver the never-answered over-cap
// session the newcomer displaces (zero if none). Taking the victim from the
// scan means an answer that lands between the plan and the eviction cannot
// leave nothing evicted and the newcomer over the cap.
//
// A session WireGuard has not answered never ends one it has answered: an
// envelope replayed from another address by an observer without the key would
// otherwise end the victim's session (lead review of PROBE-D). keyEvict takes
// only the key's settled, unanswered sessions. At the cap with every settled
// session answered, the newcomer waits over the cap and settles only once one
// of the key's sessions is no longer answered (the abandoned socket of a device
// that moved) or the key drops below its cap (settleOverKey).
//
// Only a never-answered newcomer occupies the key's single over-cap slot: a
// newer one of the same key displaces it, so a replay feed can only displace
// its own key's pending newcomer. An answered over-cap session does not block
// the key's other newcomers (two devices behind one NAT rebinding at once both
// get in at once). MaxPeers/8 (at least 1) bounds the over-cap sessions of all
// keys; when they are all taken, the oldest never-answered one of any key is
// displaced, never an answered one.
func (r *udpRelay) keyPlan(now time.Time, static *Codec) (keyAction, netip.AddrPort) {
	if r.cfg.MaxSessionsPerKey == 0 {
		return keyFree, netip.AddrPort{}
	}
	n := 0
	var unanswered, pending netip.AddrPort
	var unansweredPeer *relayPeer
	for remote, peer := range r.peers {
		if peer.static != static {
			continue
		}
		n++
		if peer.overKey {
			if !peer.confirmed.Load() {
				pending = remote
			}
			continue
		}
		if !r.answered(now, peer) && (unansweredPeer == nil || peer.created.Before(unansweredPeer.created)) {
			unanswered, unansweredPeer = remote, peer
		}
	}
	switch {
	case n < r.cfg.MaxSessionsPerKey:
		return keyFree, netip.AddrPort{}
	case unansweredPeer != nil:
		return keyEvict, unanswered
	case pending.IsValid():
		return keyOver, pending
	case r.overKey < max(1, r.cfg.MaxPeers/8):
		return keyOver, netip.AddrPort{}
	}
	var other netip.AddrPort
	var found *relayPeer
	for remote, peer := range r.peers {
		if peer.overKey && !peer.confirmed.Load() && (found == nil || peer.created.Before(found.created)) {
			other, found = remote, peer
		}
	}
	if found == nil {
		return keyRefuse, netip.AddrPort{}
	}
	return keyOver, other
}

// settleOverKey settles an over-cap session once WireGuard has answered it.
// While the key's settled sessions are below its cap and the relay's settled
// sessions below MaxPeers, it just takes its place. Otherwise it ends the key's
// settled session WireGuard answered least recently, but only one that is no
// longer answered (after a real move WireGuard answers the new address only, and
// the old socket lapses or idles out; after a replay the victim keeps being
// answered and is never ended). Until then it waits. So len(peers) − overKey
// never exceeds MaxPeers. An over-cap session that was answered and no longer is
// gives up its place.
func (r *udpRelay) settleOverKey(now time.Time, remote netip.AddrPort, peer *relayPeer) {
	if !peer.overKey {
		return
	}
	if !r.answered(now, peer) {
		if peer.confirmed.Load() {
			r.remove(remote)
		}
		return
	}
	settled := 0
	var stale netip.AddrPort
	var last int64
	for other, p := range r.peers {
		if p.static != peer.static || p == peer || p.overKey {
			continue
		}
		settled++
		if r.answered(now, p) {
			continue
		}
		if t := p.lastConfirmed.Load(); !stale.IsValid() || t < last {
			stale, last = other, t
		}
	}
	switch {
	case settled < r.cfg.MaxSessionsPerKey && len(r.peers)-r.overKey < r.cfg.MaxPeers:
	case stale.IsValid():
		r.remove(stale)
	default:
		return
	}
	peer.overKey = false
	r.overKey--
}

// answered reports whether WireGuard has answered peer with a handshake
// response or transport data within max(IdleTimeout, answeredWindow). Only an
// answered session is exempt from MaxPeersPerIP and safe from eviction by
// newcomers; a session kept open with junk the upstream never answers lapses.
func (r *udpRelay) answered(now time.Time, peer *relayPeer) bool {
	last := peer.lastConfirmed.Load()
	return last != 0 && now.UnixNano()-last < int64(max(r.cfg.IdleTimeout, answeredWindow))
}

// admit creates a session for remote, evicting the oldest unconfirmed session
// of the same IP or, at the global limit, of any IP when needed.
// admit starts a session of remote on codec; static is the relay key's codec
// it came from, codec itself unless codec holds a post-quantum session key.
func (r *udpRelay) admit(now time.Time, remote netip.AddrPort, codec, static *Codec) *relayPeer {
	bucket := ipBucket(remote.Addr())
	if r.unconfirmedAtLimit(now, bucket) && !r.evictUnconfirmed(now, bucket, true) {
		return nil
	}
	// MaxSessionsPerKey, as on HTTPS, so one relay key cannot hold MaxPeers
	// sessions from one address; see keyPlan.
	plan, victim := r.keyPlan(now, static)
	if plan == keyRefuse {
		return nil
	}
	r.remove(victim) // keyEvict's unanswered session, or the never-answered over-cap one keyOver displaces

	if plan != keyOver && len(r.peers) >= r.cfg.MaxPeers && !r.evictUnconfirmed(now, bucket, false) {
		return nil
	}
	select {
	case r.workerSlots <- struct{}{}:
	default:
		return nil
	}
	conn, err := net.DialUDP("udp", nil, r.upstream)
	if err != nil {
		<-r.workerSlots
		return nil
	}
	peer := &relayPeer{conn: conn, codec: codec, static: static, bucket: bucket, created: now, lastActive: now,
		overKey: plan == keyOver}
	peer.up = newBatchConn(conn, false)
	peer.upw = newBatchWriter(conn, peer.up, netip.AddrPort{}, RelaySocketBatch.size(true))
	r.peers[remote] = peer
	r.perIP[bucket]++
	if peer.overKey {
		r.overKey++
	}
	r.workers.Go(func() {
		defer func() { <-r.workerSlots }()
		peer.reply(r.listener, r.batch, remote)
	})
	return peer
}

// unconfirmedAtLimit reports whether bucket holds MaxPeersPerIP sessions that
// WireGuard has not confirmed. Confirmed sessions do not count: they are real
// devices, possibly many behind one carrier-grade NAT address, and MaxPeers
// bounds them. The scan runs only when the bucket's total reaches the limit.
func (r *udpRelay) unconfirmedAtLimit(now time.Time, bucket netip.Addr) bool {
	if r.perIP[bucket] < r.cfg.MaxPeersPerIP {
		return false
	}
	unconfirmed := 0
	for _, peer := range r.peers {
		if peer.bucket == bucket && !peer.overKey && !r.answered(now, peer) {
			unconfirmed++
		}
	}
	return unconfirmed >= r.cfg.MaxPeersPerIP
}

func (r *udpRelay) evictUnconfirmed(now time.Time, bucket netip.Addr, sameIP bool) bool {
	oldest := r.findUnconfirmed(now, bucket, sameIP)
	if !oldest.IsValid() {
		return false
	}
	r.remove(oldest)
	return true
}

// findUnconfirmed returns the address of the oldest session that is not live,
// of bucket only when sameIP is set, or the zero address if there is none.
// Sessions without any answer go before those that got a cookie reply, which
// may still be waiting for WireGuard's MAC2 retry.
func (r *udpRelay) findUnconfirmed(now time.Time, bucket netip.Addr, sameIP bool) netip.AddrPort {
	var oldest [2]netip.AddrPort // [0] no answer, [1] cookie seen
	var found [2]*relayPeer
	for remote, peer := range r.peers {
		if peer.overKey || r.answered(now, peer) || (sameIP && peer.bucket != bucket) {
			continue // over-cap sessions are bounded by keyPlan, not evicted as normal ones
		}
		i := 0
		if peer.cookieSeen.Load() {
			i = 1
		}
		if found[i] == nil || peer.created.Before(found[i].created) {
			oldest[i], found[i] = remote, peer
		}
	}
	if found[0] != nil {
		return oldest[0]
	}
	return oldest[1]
}

func (r *udpRelay) sweep(now time.Time) {
	for remote, pending := range r.pq {
		if !now.Before(pending.expires) {
			r.dropPending(remote)
		}
	}
	for remote, peer := range r.peers {
		ttl := unconfirmedPeerTTL
		if peer.cookieSeen.Load() {
			ttl = cookiePeerTTL
		}
		if peer.closed.Load() || now.Sub(peer.lastActive) >= r.cfg.IdleTimeout ||
			(!peer.confirmed.Load() && now.Sub(peer.created) >= ttl) {
			r.remove(remote)
			continue
		}
		r.settleOverKey(now, remote, peer)
	}
}

func (r *udpRelay) remove(remote netip.AddrPort) {
	peer := r.peers[remote]
	if peer == nil {
		return
	}
	peer.conn.Close()
	delete(r.peers, remote)
	if peer.overKey {
		r.overKey--
	}
	if r.perIP[peer.bucket]--; r.perIP[peer.bucket] <= 0 {
		delete(r.perIP, peer.bucket)
	}
}

func relayReadError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// relayPeer is one session. Only the read loop uses its plain fields.
type relayPeer struct {
	conn *net.UDPConn
	// up is conn's socket batching and upw the read loop's queue of datagrams to WireGuard (udpbatch.go); dirty
	// marks the session in udpRelay.dirty.
	up         *batchConn
	upw        *batchWriter
	dirty      bool
	codec      *Codec
	static     *Codec // The relay key's codec; codec unless the session runs on a post-quantum key.
	bucket     netip.Addr
	created    time.Time
	lastActive time.Time
	probes     tokenBucket // Health probes, once confirmed.
	// transport holds the WireGuard receiver index and the highest counter
	// of the current and the previous keypair in this session's data.
	transport [2]transportCounter
	// handshakes bounds the handshake nonces the session adds to the shared
	// freshness cache.
	handshakes tokenBucket
	// overKey marks a session admitted over MaxSessionsPerKey, waiting in its
	// key's over-cap slot until it settles (udpRelay.settleOverKey).
	overKey bool
	// nextSettle: the read loop re-evaluates an over-cap session's settling no
	// sooner than this (the sweep always does).
	nextSettle time.Time
	// confirmed: WireGuard has answered with a handshake response or transport
	// data at least once. lastConfirmed is when it last did (Unix ns); only a
	// recent answer counts (udpRelay.answered).
	confirmed     atomic.Bool
	lastConfirmed atomic.Int64
	// cookieSeen: WireGuard answered with a cookie reply.
	cookieSeen atomic.Bool
	closed     atomic.Bool
}

type transportCounter struct {
	index   uint32
	counter uint64
	valid   bool
}

// observe records the receiver index and counter of WireGuard transport data
// the session forwards.
func (p *relayPeer) observe(payload []byte) {
	index, counter, ok := transportHeader(payload)
	if !ok {
		return
	}
	for i := range p.transport {
		if t := &p.transport[i]; t.valid && t.index == index {
			t.counter = max(t.counter, counter)
			return
		}
	}
	p.transport[1] = p.transport[0]
	p.transport[0] = transportCounter{index: index, counter: counter, valid: true}
}

// carried reports whether the session forwarded transport data with this
// receiver index and a counter at least as high.
func (p *relayPeer) carried(index uint32, counter uint64) bool {
	for _, t := range p.transport {
		if t.valid && t.index == index && counter <= t.counter {
			return true
		}
	}
	return false
}

func (p *relayPeer) reply(listener *net.UDPConn, batch *batchConn, remote netip.AddrPort) {
	defer p.closed.Store(true)
	defer p.conn.Close()
	// Reads from WireGuard a batch at a time and writes the envelopes to the client a batch at a time, flushed
	// before every read that would block (RelaySocketBatch, udpbatch.go).
	size := RelaySocketBatch.size(true)
	reader := newUDPBatchReader(p.conn, p.up, MaxPayloadSize+1, size)
	out := newBatchWriter(listener, batch, remote, size)
	for {
		if !reader.pending() {
			_ = out.flush()
		}
		payload, _, err := reader.next()
		if err != nil {
			return
		}
		if !isWireGuardFrame(payload) {
			continue
		}
		if confirms(payload) {
			p.lastConfirmed.Store(time.Now().UnixNano())
			p.confirmed.Store(true)
		} else if binary.LittleEndian.Uint32(payload[:4]) == 3 {
			p.cookieSeen.Store(true)
		}
		data, err := p.codec.Seal(ServerToClient, Data, payload)
		if err == nil {
			_ = out.write(data)
		}
	}
}

// transportHeader returns the receiver index and counter of a WireGuard
// transport data message.
func transportHeader(payload []byte) (uint32, uint64, bool) {
	if len(payload) < 16 || binary.LittleEndian.Uint32(payload[:4]) != 4 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(payload[4:8]), binary.LittleEndian.Uint64(payload[8:16]), true
}

// confirms reports whether an upstream frame shows that the session belongs to
// a configured WireGuard peer: a handshake response (type 2) or transport data
// (type 4). A cookie reply (type 3) does not: WireGuard sends one under load to
// any initiation with a valid MAC1, which needs only the server's public key,
// so a relay-key holder without a working peer could otherwise get sessions
// confirmed and exempt from MaxPeersPerIP (R1). Cookie replies are still
// forwarded.
func confirms(payload []byte) bool {
	t := binary.LittleEndian.Uint32(payload[:4])
	return t == 2 || t == 4
}

func isWireGuardFrame(payload []byte) bool {
	if len(payload) < 4 || len(payload) > MaxPayloadSize {
		return false
	}
	switch binary.LittleEndian.Uint32(payload[:4]) {
	case 1:
		return len(payload) == 148
	case 2:
		return len(payload) == 92
	case 3:
		return len(payload) == 64
	case 4:
		return len(payload) >= 32
	default:
		return false
	}
}
