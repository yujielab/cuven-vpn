package cuventransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxPeers      = 64
	maxRelayPeers        = 256
	defaultMaxPeersPerIP = 4
	maxRelayKeys         = 32
	defaultPeerIdle      = time.Minute
)

// Tests shorten these.
var (
	unconfirmedPeerTTL = 5 * time.Second
	relaySweepInterval = time.Second
)

// RelayConfig configures a relay listener. Key and Keys are merged; a relay
// accepts up to 32 distinct keys so deployments can rotate or revoke them.
type RelayConfig struct {
	Key      []byte
	Keys     [][]byte
	Upstream netip.AddrPort
	MaxPeers int
	// MaxPeersPerIP limits concurrent sessions per IPv4 address or IPv6 /64.
	// Zero selects 4.
	MaxPeersPerIP int
	IdleTimeout   time.Duration
	// Version selects the envelope version. Zero selects version 3. Versions
	// 1 and 2 exist only for raw UDP relays serving old clients.
	Version Version
}

func applyRelayDefaults(cfg *RelayConfig) ([][]byte, error) {
	if !cfg.Upstream.Addr().Unmap().IsLoopback() || cfg.Upstream.Port() == 0 {
		return nil, errors.New("WireGuard upstream must be a loopback IP address with a nonzero port")
	}
	if cfg.MaxPeers == 0 {
		cfg.MaxPeers = defaultMaxPeers
	}
	if cfg.MaxPeers < 1 || cfg.MaxPeers > maxRelayPeers {
		return nil, errors.New("relay peer limit must be between 1 and 256")
	}
	if cfg.MaxPeersPerIP == 0 {
		cfg.MaxPeersPerIP = defaultMaxPeersPerIP
	}
	if cfg.MaxPeersPerIP < 1 || cfg.MaxPeersPerIP > maxRelayPeers {
		return nil, errors.New("relay per-IP peer limit must be between 1 and 256")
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
	var keys [][]byte
	for _, key := range append([][]byte{cfg.Key}, cfg.Keys...) {
		if key == nil {
			continue
		}
		if err := validateKey(key); err != nil {
			return nil, err
		}
		duplicate := false
		for _, existing := range keys {
			duplicate = duplicate || bytes.Equal(existing, key)
		}
		if !duplicate {
			keys = append(keys, bytes.Clone(key))
		}
	}
	if len(keys) == 0 {
		return nil, errKeySize
	}
	if len(keys) > maxRelayKeys {
		return nil, errors.New("relay accepts at most 32 keys")
	}
	return keys, nil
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

// ServeRelay owns listener and forwards authenticated envelopes to a loopback
// WireGuard endpoint. Separate upstream sockets let WireGuard authenticate each
// source address change using its own packet counters and handshake timestamps.
//
// Version 3 Probes and every Data envelope that would create a session must
// carry a nonce the relay has not seen within the freshness window, so a
// recorded envelope cannot be replayed to confirm the relay or to occupy a
// session slot. Data for an existing session is only checked for freshness;
// WireGuard rejects replays inside its own window. A session stays unconfirmed
// until WireGuard answers it and is evicted after five seconds without an
// answer, or earlier when a new session needs its slot.
func ServeRelay(ctx context.Context, listener *net.UDPConn, cfg RelayConfig) error {
	if listener == nil {
		return errors.New("relay requires a bound UDP socket")
	}
	defer listener.Close()
	keys, err := applyRelayDefaults(&cfg)
	if err != nil {
		return err
	}
	cfg.Key, cfg.Keys = nil, nil // The codecs hold the only copies the relay keeps.
	r := &udpRelay{
		listener: listener,
		upstream: net.UDPAddrFromAddrPort(cfg.Upstream),
		cfg:      cfg,
		peers:    make(map[netip.AddrPort]*relayPeer, cfg.MaxPeers),
		perIP:    make(map[netip.Addr]int),
		fresh:    newFreshnessCache(freshNonceCapacity),
		// Reply goroutines of evicted sessions exit as soon as their socket
		// closes. The extra room keeps eviction from waiting for them.
		workerSlots: make(chan struct{}, 2*cfg.MaxPeers),
	}
	for _, key := range keys {
		codec, err := NewCodecVersion(key, cfg.Version)
		clear(key)
		if err != nil {
			return err
		}
		r.codecs = append(r.codecs, codec)
	}
	if cfg.Version < Version3 {
		r.legacy = newReplayCache(replayCapacity)
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	defer func() {
		listener.Close()
		for remote := range r.peers {
			r.remove(remote)
		}
		r.workers.Wait()
	}()
	return relayReadError(ctx, r.serve())
}

type udpRelay struct {
	listener    *net.UDPConn
	upstream    *net.UDPAddr
	cfg         RelayConfig
	codecs      []*Codec
	peers       map[netip.AddrPort]*relayPeer
	perIP       map[netip.Addr]int
	fresh       *freshnessCache
	legacy      *replayCache // Version 1 and 2 only.
	workerSlots chan struct{}
	workers     sync.WaitGroup
}

func (r *udpRelay) serve() error {
	var packet [MaxDatagramSize + 1]byte
	var cleartext [MaxDatagramSize]byte
	var nextSweep time.Time
	for {
		now := time.Now()
		if !now.Before(nextSweep) {
			r.sweep(now)
			nextSweep = now.Add(relaySweepInterval)
			if err := r.listener.SetReadDeadline(nextSweep); err != nil {
				return err
			}
		}
		n, remote, err := r.listener.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				continue
			}
			return err
		}
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		r.handle(time.Now(), remote, packet[:n], cleartext[:0])
	}
}

func (r *udpRelay) handle(now time.Time, remote netip.AddrPort, packet, dst []byte) {
	peer := r.peers[remote]
	if peer != nil && peer.closed.Load() {
		r.remove(remote)
		peer = nil
	}
	var preferred *Codec
	if peer != nil {
		preferred = peer.codec
	}
	codec, kind, payload, ok := r.open(preferred, dst, packet)
	if !ok {
		return
	}
	nonce := codec.nonce(packet)
	if kind == Probe {
		if r.legacy != nil && !r.legacy.add(nonce) {
			return
		}
		if !r.fresh.add(now, nonce) {
			return
		}
		// The policy sizes the ACK on its own, so it does not mirror the probe.
		if ack, err := codec.Seal(ServerToClient, ProbeAck, payload); err == nil {
			_, _ = r.listener.WriteToUDPAddrPort(ack, remote)
		}
		return
	}
	if !isWireGuardFrame(payload) || (peer != nil && codec != peer.codec) {
		return // A session keeps the key that created it.
	}
	if r.legacy != nil && !r.legacy.add(nonce) {
		return
	}
	if peer == nil {
		if !r.fresh.add(now, nonce) {
			return
		}
		if peer = r.admit(now, remote, codec); peer == nil {
			return
		}
	}
	if _, err := peer.conn.Write(payload); err == nil {
		peer.lastActive = now
	}
}

// open trial-decrypts packet, starting with the codec of the sending session.
func (r *udpRelay) open(preferred *Codec, dst, packet []byte) (*Codec, Kind, []byte, bool) {
	if preferred != nil {
		if kind, payload, err := preferred.OpenTo(ClientToServer, dst, packet); err == nil {
			return preferred, kind, payload, true
		}
	}
	for _, codec := range r.codecs {
		if codec == preferred {
			continue
		}
		if kind, payload, err := codec.OpenTo(ClientToServer, dst, packet); err == nil {
			return codec, kind, payload, true
		}
	}
	return nil, 0, nil, false
}

// admit creates a session for remote, evicting the oldest unconfirmed session
// of the same IP or, at the global limit, of any IP when needed.
func (r *udpRelay) admit(now time.Time, remote netip.AddrPort, codec *Codec) *relayPeer {
	bucket := ipBucket(remote.Addr())
	if r.perIP[bucket] >= r.cfg.MaxPeersPerIP && !r.evictUnconfirmed(bucket, true) {
		return nil
	}
	if len(r.peers) >= r.cfg.MaxPeers && !r.evictUnconfirmed(bucket, false) {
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
	peer := &relayPeer{conn: conn, codec: codec, bucket: bucket, created: now, lastActive: now}
	r.peers[remote] = peer
	r.perIP[bucket]++
	r.workers.Go(func() {
		defer func() { <-r.workerSlots }()
		peer.reply(r.listener, remote)
	})
	return peer
}

func (r *udpRelay) evictUnconfirmed(bucket netip.Addr, sameIP bool) bool {
	var oldest netip.AddrPort
	var found *relayPeer
	for remote, peer := range r.peers {
		if peer.confirmed.Load() || (sameIP && peer.bucket != bucket) {
			continue
		}
		if found == nil || peer.created.Before(found.created) {
			oldest, found = remote, peer
		}
	}
	if found == nil {
		return false
	}
	r.remove(oldest)
	return true
}

func (r *udpRelay) sweep(now time.Time) {
	for remote, peer := range r.peers {
		if peer.closed.Load() || now.Sub(peer.lastActive) >= r.cfg.IdleTimeout ||
			(!peer.confirmed.Load() && now.Sub(peer.created) >= unconfirmedPeerTTL) {
			r.remove(remote)
		}
	}
}

func (r *udpRelay) remove(remote netip.AddrPort) {
	peer := r.peers[remote]
	if peer == nil {
		return
	}
	peer.conn.Close()
	delete(r.peers, remote)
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

type relayPeer struct {
	conn       *net.UDPConn
	codec      *Codec
	bucket     netip.Addr
	created    time.Time
	lastActive time.Time
	confirmed  atomic.Bool // WireGuard has answered this session.
	closed     atomic.Bool
}

func (p *relayPeer) reply(listener *net.UDPConn, remote netip.AddrPort) {
	defer p.closed.Store(true)
	defer p.conn.Close()
	var packet [MaxPayloadSize + 1]byte
	for {
		size, err := p.conn.Read(packet[:])
		if err != nil {
			return
		}
		payload := packet[:size]
		if !isWireGuardFrame(payload) {
			continue
		}
		p.confirmed.Store(true)
		data, err := p.codec.Seal(ServerToClient, Data, payload)
		if err == nil {
			_, _ = listener.WriteToUDPAddrPort(data, remote)
		}
	}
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
