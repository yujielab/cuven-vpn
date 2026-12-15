package wg

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// 快速恢复连接 (DESIGN19 REL-1b, 实验性, off; protocol in docs/roadmap/handoff/hs.md §REL-1b): on a reconnect to
// a relay this profile already reached, the HTTPS/3 carrier resumes TLS with 0-RTT and sends the CONNECT-UDP request
// and the probe in its first flight, so the relay's answer and the probe's acknowledgment come back with the
// handshake: the carrier is up one round trip after the dial instead of two.
//
//   - Only the request and the probe capsule are early data. The authorization is the early form (a single-use
//     nonce, cuventransport.HTTPS3EarlyAuthorization) and the codec is derived from the relay key, the nonce and the
//     stream (cuventransport.NewHTTPS3EarlyCodec): no TLS exporter exists before the handshake. The relay accepts
//     each nonce once and derives nothing for a nonce it has seen, so a replayed flight gets nothing.
//   - Phase 1 returns at once, so the race (carriers_race.go) gets no liveness signal from it; instead the handshake
//     must complete within the race's head start (max(300 ms, 3 × the relay's last smoothed RTT)), or the connection
//     is closed, the relay's remembered state forgotten, and the race run again cold (a 1-RTT QUIC dial, TCP after
//     the head start), so a network slower than last time is never marked QUIC-impaired for it (errEarlyLate).
//   - The relay's HTTP/3 SETTINGS are remembered in memory per profile (quic-go patch 21); tickets live in the
//     profile's in-memory session cache. Nothing is persisted: the first connect after the process starts is cold.
//   - Never with the QUIC persona or stage B (a TLS driver never gives 0-RTT keys), so the switch has no effect
//     there; the 实验性功能 row is listed for 标准 only (never 高安全 or 智能).
//   - A relay that rejects 0-RTT (a restart lost its ticket keys) or answers 425 (it cannot vouch for the nonce)
//     costs the round trip saved: the request is redone in 1-RTT on the same connection, with today's
//     exporter-bound authorization and codec.

var fastResume atomic.Bool

// earlyInitiation (REL-1b, 0-RTT initiation; off by default: hs, the area owner, keeps 0-RTT to the request and
// probe until a replay review clears it): the held WireGuard handshake
// initiation rides the 0-RTT flight behind the probe, so a relay that forwards it on the admitted nonce
// (cuventransport HTTPS3Options.EarlyInitiation) answers WireGuard with the handshake: data flows one round trip
// sooner. Replay: the relay admits each early nonce once per process and its ticket keys die with it, so a replayed
// flight opens no session and reaches no WireGuard; WireGuard itself refuses a repeated initiation (TAI64N
// timestamp). A relay without the option holds the initiation until the handshake completes, as before (no gain, no
// loss). On a 425 or a rejected 0-RTT the request is redone in 1-RTT with the initiation in its flight.
var earlyInitiation atomic.Bool

// SetEarlyInitiation turns the 0-RTT initiation on or off for carriers dialled afterwards.
func SetEarlyInitiation(on bool) { earlyInitiation.Store(on) }

// EarlyInitiation reports whether a 0-RTT flight may carry the held WireGuard initiation.
func EarlyInitiation() bool { return earlyInitiation.Load() }

// SetFastResume turns 快速恢复连接 on or off for HTTPS/3 carriers dialled afterwards (WP-APP's 实验性功能 switch;
// off by default).
func SetFastResume(on bool) { fastResume.Store(on) }

// FastResume reports whether HTTPS/3 carriers dialled now try 0-RTT.
func FastResume() bool { return fastResume.Load() }

// maxRememberedRelays bounds the relays whose SETTINGS a profile remembers.
const maxRememberedRelays = sessionCacheSize

// earlyMemory remembers, per relay (authority and server name), that its HTTP/3 SETTINGS enabled Extended CONNECT
// and HTTP datagrams, and the last smoothed RTT per network (netpath.Hint.Key) the relay was reached on. In memory
// only; safe for concurrent use.
type earlyMemory struct {
	mu    sync.Mutex
	relay map[string]earlyRelay
}

type earlyRelay struct {
	srtt map[string]time.Duration // by network
}

// maxRememberedNetworks bounds the RTT samples kept per relay.
const maxRememberedNetworks = 8

func newEarlyMemory() *earlyMemory { return &earlyMemory{relay: map[string]earlyRelay{}} }

func earlyKey(opts https3Options, serverName string) string {
	return opts.authority + "\x00" + serverName + opts.cacheScope
}

// get returns the remembered SETTINGS, or nil.
func (m *earlyMemory) get(key string) *http3.Settings {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.relay[key]; !ok {
		return nil
	}
	return &http3.Settings{EnableExtendedConnect: true, EnableDatagrams: true}
}

// liveness returns the 0-RTT liveness bound on network: max(300 ms, 3 × the RTT last measured to the relay on that
// network). ok is false without a sample for that network (a network not seen with this relay since the process
// started): the caller then uses the race's head start, as a dial without 0-RTT would (lead decision on R3's review:
// with no bound, a new network with UDP blocked waited for QUIC's own timeout before TCP).
func (m *earlyMemory) liveness(key, network string) (time.Duration, bool) {
	if m == nil {
		return 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	srtt, ok := m.relay[key].srtt[network]
	if !ok {
		return 0, false
	}
	return max(minHeadStart, 3*srtt), true
}

// put remembers usable SETTINGS and the RTT measured on network; anything else forgets the relay.
func (m *earlyMemory) put(key, network string, s *http3.Settings, srtt time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s == nil || !s.EnableExtendedConnect || !s.EnableDatagrams {
		delete(m.relay, key)
		return
	}
	if _, ok := m.relay[key]; !ok && len(m.relay) >= maxRememberedRelays {
		for k := range m.relay { // any one: a profile names few relays
			delete(m.relay, k)
			break
		}
	}
	r := m.relay[key]
	if r.srtt == nil {
		r.srtt = map[string]time.Duration{}
	}
	if _, ok := r.srtt[network]; !ok && len(r.srtt) >= maxRememberedNetworks {
		for k := range r.srtt {
			delete(r.srtt, k)
			break
		}
	}
	r.srtt[network] = srtt
	m.relay[key] = r
}

func (m *earlyMemory) forget(key string) { m.put(key, "", nil, 0) }

// rememberSettings stores the relay's SETTINGS once they arrive, and forgets them when the connection is closed
// because they were reduced after 0-RTT (patch 21's H3_SETTINGS_ERROR), so the next dial is 1-RTT.
func (p *https3Pending) rememberSettings() {
	memory, key := p.opts.persona.early, earlyKey(p.opts, p.serverName)
	if memory == nil || !FastResume() {
		return
	}
	client, conn := p.client, p.qc.Conn
	go func() {
		defer crash.Guard("wg/https3_early:144")
		select {
		case <-client.ReceivedSettings():
			memory.put(key, p.opts.hint.Key(), client.Settings(), conn.ConnectionStats().SmoothedRTT)
		case <-conn.Context().Done():
			var appErr *quic.ApplicationError
			if errors.As(context.Cause(conn.Context()), &appErr) && !appErr.Remote &&
				appErr.ErrorCode == quic.ApplicationErrorCode(http3.ErrCodeSettingsError) {
				memory.forget(key)
			}
		}
	}()
}

// errEarlyRetry: the 0-RTT request was not accepted (0-RTT rejected, or 425); redo it in 1-RTT.
var errEarlyRetry = errors.New("Cuven HTTPS/3: redo the early request in 1-RTT")

// noEarly marks a connect that must not dial with 0-RTT: the cold rerun after errEarlyLate, which so can never
// recurse (R3).
type noEarlyKey struct{}

// withoutEarly returns ctx for a connect that dials without 0-RTT.
func withoutEarly(ctx context.Context) context.Context {
	return context.WithValue(ctx, noEarlyKey{}, true)
}

func earlyAllowed(ctx context.Context) bool { return ctx.Value(noEarlyKey{}) == nil }

// errEarlyLate: the resumed handshake missed the liveness bound. The remembered SETTINGS and RTT are forgotten, so
// the caller redials cold, with today's race (a 1-RTT QUIC dial, TCP after the head start): a slower network than
// last time (a network change, a lost Initial) is not taken for impaired QUIC.
var errEarlyLate = errors.New("Cuven HTTPS/3: the resumed handshake missed its liveness bound")

// connectEarly sends the CONNECT-UDP request and the probe as 0-RTT data and starts the carrier on the relay's
// answer. It returns errEarlyRetry, with the connection ready for a 1-RTT request, when the relay rejected 0-RTT or
// answered 425; any other error closes the connection.
func (p *https3Pending) connectEarly(ctx context.Context, probe, initiation []byte, stopCancellation func() bool) (*https3Carrier, *cuventransport.Codec, error) {
	connection := p.qc.Conn
	// The liveness bound: a handshake that has not completed by the race's head start fails the carrier: 3 × the RTT
	// measured to this relay on this network, or, on a network without a sample, the race's own head start.
	var late atomic.Bool
	bound, ok := p.opts.persona.early.liveness(earlyKey(p.opts, p.serverName), p.opts.hint.Key())
	if !ok {
		bound = minHeadStart
		if p.opts.headStart != nil {
			bound = p.opts.headStart()
		}
	}
	liveness := time.AfterFunc(bound, func() {
		select {
		case <-connection.HandshakeComplete():
		default:
			late.Store(true)
			_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		}
	})
	defer liveness.Stop()
	carrier, codec, err := p.sendEarly(ctx, probe, initiation, stopCancellation)
	if err != nil && late.Load() {
		if memory := p.opts.persona.early; memory != nil {
			memory.forget(earlyKey(p.opts, p.serverName))
		}
		return nil, nil, fmt.Errorf("%w: %w", errEarlyLate, err)
	}
	switch {
	case err == nil:
		p.rememberSettings()
		return carrier, codec, nil
	case errors.Is(err, errEarlyRetry):
		return nil, nil, err
	case errors.Is(err, quic.Err0RTTRejected):
		// The 0-RTT streams are gone; continue in 1-RTT on the same connection with a new HTTP/3 client, as
		// without 0-RTT (the relay's SETTINGS are awaited again).
		if _, err := connection.NextConnection(ctx); err != nil {
			return nil, nil, fmt.Errorf("Cuven HTTPS/3 TLS handshake: %w", err)
		}
		p.transport.RememberedSettings = nil
		p.client = p.transport.NewClientConn(connection)
		if err := p.awaitSettings(ctx); err != nil {
			return nil, nil, err
		}
		return nil, nil, errEarlyRetry
	default:
		return nil, nil, err
	}
}

func (p *https3Pending) sendEarly(ctx context.Context, probe, initiation []byte, stopCancellation func() bool) (*https3Carrier, *cuventransport.Codec, error) {
	connection := p.qc.Conn
	stream, err := p.client.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 open request stream: %w", err)
	}
	var nonce [cuventransport.EarlyNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, err
	}
	// The first 8 bytes carry this device's clock (Unix milliseconds): a relay with a long -early-window admits a
	// nonce only near its own clock, so it remembers nonces for minutes while tickets stay usable for hours. The rest
	// stays random; to a relay with the original rules the nonce is just bytes.
	binary.BigEndian.PutUint64(nonce[:8], uint64(time.Now().UnixMilli()))
	authorization, err := cuventransport.HTTPS3EarlyAuthorization(p.opts.relayKey, nonce, p.opts.client.Header())
	if err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 early authorization: %w", err)
	}
	codec, err := cuventransport.NewHTTPS3EarlyCodec(p.opts.relayKey, nonce, stream.StreamID())
	if err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 session key: %w", err)
	}
	carrier, codec, err := p.exchange(ctx, stream, codec, p.connectRequest(authorization), probe, initiation, true, stopCancellation)
	if err != nil {
		return nil, nil, err
	}
	// An answer arrives only with the handshake's keys, and only if 0-RTT was accepted; check both anyway.
	select {
	case <-connection.HandshakeComplete():
	default:
		_ = carrier.Close()
		return nil, nil, errors.New("Cuven HTTPS/3: an early answer before the handshake")
	}
	state := connection.ConnectionState()
	if !state.Used0RTT || !state.SupportsDatagrams.Remote {
		_ = carrier.Close()
		if !state.SupportsDatagrams.Remote {
			p.abandon()
			p.dropUnmarkedTicket() // PROBE-1: the resumed ticket did not carry the mark
		}
		return nil, nil, errors.New("Cuven HTTPS/3 relay does not support CONNECT-UDP datagrams")
	}
	// From here the session's envelopes are bound to the TLS session: the exporter-bound codec, as on the 1-RTT
	// path (Codec.Upgrade); no envelope has been opened yet (the carrier only queues them).
	session, err := sessionCodecV4(p.opts.relayKey, state, carrier.stream.StreamID(), carrier.features)
	if err == nil && session == nil {
		session, err = cuventransport.NewHTTPS3CodecSession(p.opts.relayKey, cuventransport.TLSSessionFromQUIC(state), carrier.stream.StreamID())
	}
	if err == nil {
		err = codec.Upgrade(session)
	}
	if err != nil {
		_ = carrier.Close()
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 session key: %w", err)
	}
	return carrier, codec, nil
}

// connectRequest is the CONNECT-UDP request with authorization.
func (p *https3Pending) connectRequest(authorization string) *http.Request {
	return newConnectUDPRequest(p.opts, p.serverName, p.port, authorization)
}
