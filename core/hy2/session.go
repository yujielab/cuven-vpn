package hy2

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// sessionTiming bounds the session's recovery. Tests shorten it.
type sessionTiming struct {
	// outage is how long the session may go without a connection while a
	// path is usable before it fails.
	outage time.Duration
}

var defaultSessionTiming = sessionTiming{outage: 20 * time.Second}

// reconnectBackoff is the pause before each further reconnect attempt,
// jittered by ±25 %; the last value repeats.
var reconnectBackoff = []time.Duration{
	0, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
}

// stormHealthy is how long without a reconnect ends a reconnect storm (reconnect).
const stormHealthy = 10 * time.Second

var (
	errReconnecting = errors.New("Hysteria connection is reconnecting")
	errSessionEnded = errors.New("Hysteria session ended")
)

// Session keeps one Hysteria 2 profile connected: it moves the connection to
// a new socket when the network changes or the path stalls (the server
// follows the new address), and dials a new connection when the old one
// ends. A swap loses nothing; a reconnect resets proxied TCP flows and
// closes UDP sessions, which the caller opens again.
type Session struct {
	config Config
	timing sessionTiming
	keeper *keeper

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	ended  sync.Once

	client     atomic.Pointer[Client]
	udpEnabled bool
	remote     atomic.Pointer[netip.AddrPort]

	hint      atomic.Pointer[netpath.Hint]
	hintKnown atomic.Bool
	stallCh   chan struct{}
	netCh     chan struct{}
	watchdog  *netpath.Watchdog
	// swapWatch is set after a stall swap; sends after it are noted in
	// sentAfterSwap.
	swapWatch     atomic.Bool
	sentAfterSwap atomic.Bool
	raceCancel    atomic.Pointer[context.CancelFunc]

	retiredMu  sync.Mutex
	retired    struct{ packets, sent, received uint64 }
	floors     struct{ packets, sent, received atomic.Uint64 }
	reconnects atomic.Int64
	// installedAt is when the current connection was installed (wall-clock Unix nanoseconds); stormAttempt carries
	// the reconnect backoff across reconnects while connections die young, and stormAt is the storm's latest
	// reconnect
	// young (reconnect; only the supervise goroutine touches them).
	installedAt  atomic.Int64
	stormAttempt int
	stormAt      int64
	// lastProxied is when the session last proxied a write for the user (Unix nanoseconds): a connection that
	// carried none dies young whatever its life (the storm guard).
	lastProxied atomic.Int64
	swaps       atomic.Int64
	// pathDebounced counts network changes dropped because the path ended where the socket is (A1).
	pathDebounced atomic.Int64
	curve         atomic.Uint32
}

// DialSession connects and authenticates like Dial, then keeps the session
// connected until Close or until no connection could be made for 20 s while
// a network was usable. ctx bounds only the first connection.
func DialSession(ctx context.Context, config Config) (*Session, error) {
	return dialSession(ctx, config, defaultSessionTiming)
}

func dialSession(ctx context.Context, config Config, timing sessionTiming) (*Session, error) {
	lifetime, cancel := context.WithCancel(context.Background())
	s := &Session{
		config:  config,
		timing:  timing,
		ctx:     lifetime,
		cancel:  cancel,
		done:    make(chan struct{}),
		stallCh: make(chan struct{}, 1),
		netCh:   make(chan struct{}, 1),
	}
	hint := config.Hint
	s.hint.Store(&hint)
	s.keeper = newKeeper(config.Obfuscation, func() *quic.Conn {
		if c := s.client.Load(); c != nil {
			return c.connection
		}
		return nil
	})
	s.watchdog = netpath.NewWatchdog(s.PacketsReceived, s.rtt, func() { post(s.stallCh) })
	client, err := s.dialClient(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	s.udpEnabled = client.UDPEnabled()
	s.install(client)
	go s.keeper.run(lifetime)
	go s.supervise()
	return s, nil
}

func post(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Session) currentHint() netpath.Hint { return *s.hint.Load() }

func (s *Session) pathUsable() bool { return !s.hintKnown.Load() || s.currentHint().Available }

func (s *Session) dialClient(ctx context.Context) (*Client, error) {
	config := s.config
	config.Hint = s.currentHint()
	return dial(ctx, config, s.keeper.ownsKeepalive())
}

func (s *Session) install(client *Client) {
	send := s.noteSend
	client.onSend.Store(&send)
	client.path.socket.OnWriteError(s.watchdog.Kick)
	if remote, ok := client.connection.RemoteAddr().(*net.UDPAddr); ok {
		addr := remote.AddrPort()
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		s.remote.Store(&addr)
	}
	if curve := client.connection.ConnectionState().TLS.CurveID; curve != 0 {
		s.curve.Store(uint32(curve))
	}
	s.installedAt.Store(time.Now().UnixNano())
	s.client.Store(client)
}

func (s *Session) noteSend() {
	s.lastProxied.Store(time.Now().UnixNano())
	s.watchdog.NoteSend()
	if s.swapWatch.Load() {
		s.sentAfterSwap.Store(true)
	}
}

func (s *Session) rtt() (time.Duration, time.Duration) {
	if c := s.client.Load(); c != nil {
		stats := c.connection.ConnectionStats()
		return stats.SmoothedRTT, stats.MeanDeviation
	}
	return 0, 0
}

// retire moves a closed client's counters to the retired totals.
func (s *Session) retire(c *Client) {
	stats := c.connection.ConnectionStats()
	_ = c.Close()
	s.retiredMu.Lock()
	s.retired.packets += stats.PacketsReceived
	s.retired.sent += stats.BytesSent
	s.retired.received += stats.BytesReceived
	s.retiredMu.Unlock()
}

func (s *Session) supervise() {
	var swapCheck *time.Timer
	var swapBaseline uint64
	defer func() {
		if swapCheck != nil {
			swapCheck.Stop()
		}
	}()
	for {
		c := s.client.Load()
		var closed <-chan struct{}
		if c != nil {
			closed = c.Done()
		}
		var swapC <-chan time.Time
		if swapCheck != nil {
			swapC = swapCheck.C
		}
		select {
		case <-s.ctx.Done():
			return
		case <-closed:
			s.reconnect()
		case <-s.stallCh:
			if c == nil || !s.pathUsable() {
				continue
			}
			if swapCheck != nil {
				// The stall persists after a swap: the path is not the
				// problem, so connect again.
				swapCheck.Stop()
				swapCheck = nil
				s.swapWatch.Store(false)
				s.reconnect()
				continue
			}
			// A stall alone never resets proxied flows: move to a fresh
			// socket on the same network first.
			if err := c.path.socket.Swap(s.currentHint()); err != nil {
				s.reconnect()
				continue
			}
			s.swaps.Add(1)
			swapBaseline = s.PacketsReceived()
			s.sentAfterSwap.Store(false)
			s.swapWatch.Store(true)
			swapCheck = time.NewTimer(2 * s.watchdog.Threshold())
		case <-swapC:
			swapCheck = nil
			s.swapWatch.Store(false)
			if s.PacketsReceived() == swapBaseline && s.sentAfterSwap.Load() {
				s.reconnect()
			}
		case <-s.netCh:
			if c == nil || !s.pathUsable() {
				continue
			}
			// Debounce (A1): updates that ended on the path the socket already uses move nothing.
			if on, hint := c.path.socket.On(), s.currentHint(); on.SameInterface(hint) && on.Network == hint.Network {
				s.pathDebounced.Add(1)
				continue
			}
			if err := c.path.socket.Swap(s.currentHint()); err != nil {
				s.reconnect()
				continue
			}
			s.swaps.Add(1)
		}
	}
}

// reconnect replaces the connection, with backoff between attempts, until
// the outage budget is spent while a path is usable. A server (or an on-path
// attacker) that drops every connection at once made this reconnect at full
// handshake speed forever (R4's hostile-relay audit): after a young death (the
// connection lived less than max(1 s, 4 × SRTT), or proxied nothing for the
// user), reconnect continues the previous backoff, holding a storm to one
// handshake per about 4 s; while the user's traffic flows, a server that kills
// each connection after a second looks like a flaky link and gets about one per
// second. A
// connection that lived longer (a merely flaky link), or stormHealthy without
// a reconnect, restarts at the immediate first attempt. The outage budget
// counts only time without a connection in this reconnect, never a
// connection's life (R4's second review).
func (s *Session) reconnect() {
	var srtt time.Duration
	if old := s.client.Swap(nil); old != nil {
		srtt = old.connection.ConnectionStats().SmoothedRTT
		s.retire(old)
	}
	now := time.Now().UnixNano()
	installed := s.installedAt.Load()
	lived := time.Duration(now - installed)
	young := lived >= 0 && (lived < max(time.Second, 4*srtt) || s.lastProxied.Load() <= installed)
	if since := time.Duration(now - s.stormAt); installed == 0 || !young || since >= stormHealthy || since < 0 {
		s.stormAttempt, s.stormAt = 0, 0
	}
	var online time.Duration
	first := s.stormAttempt
	mark := time.Now()
	lastErr := errSessionEnded
	if first > 0 {
		timer := time.NewTimer(jitter(reconnectBackoff[min(first, len(reconnectBackoff)-1)]))
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-s.netCh:
		case <-timer.C:
		}
		timer.Stop()
	}
	for attempt := first; s.ctx.Err() == nil; attempt++ {
		now := time.Now()
		if s.pathUsable() {
			online += now.Sub(mark)
		}
		mark = now
		if online >= s.timing.outage {
			s.end(fmt.Errorf("%w: %w", errSessionEnded, lastErr))
			return
		}
		if !s.pathUsable() {
			select {
			case <-s.ctx.Done():
				return
			case <-s.netCh:
			}
			mark, attempt = time.Now(), -1
			continue
		}
		dialCtx, cancel := context.WithTimeout(s.ctx, s.timing.outage-online)
		s.raceCancel.Store(&cancel)
		client, err := s.dialClient(dialCtx)
		s.raceCancel.Store(nil)
		cancel()
		if err == nil && s.ctx.Err() != nil {
			// Closed while connecting.
			_ = client.Close()
			return
		}
		if err == nil {
			s.stormAttempt, s.stormAt = attempt+1, time.Now().UnixNano()
			s.install(client)
			s.reconnects.Add(1)
			select {
			case <-s.stallCh:
			default:
			}
			return
		}
		if err != context.Canceled && err != context.DeadlineExceeded {
			lastErr = err
		}
		if errors.Is(err, errAuthRejected) {
			// The credential was revoked; retrying cannot help.
			s.end(err)
			return
		}
		timer := time.NewTimer(jitter(reconnectBackoff[min(attempt, len(reconnectBackoff)-1)]))
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-s.netCh:
			attempt = -1
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (s *Session) end(error) {
	s.ended.Do(func() {
		close(s.done)
		s.cancel()
		s.watchdog.Stop()
	})
}

func jitter(d time.Duration) time.Duration {
	var random [8]byte
	_, _ = rand.Read(random[:])
	f := 0.75 + 0.5*float64(binary.LittleEndian.Uint64(random[:])>>11)/float64(1<<53)
	return time.Duration(float64(d) * f)
}

// OpenTCP opens a proxy stream on the current connection.
func (s *Session) OpenTCP(ctx context.Context, address string) (net.Conn, error) {
	c := s.client.Load()
	if c == nil {
		return nil, errReconnecting
	}
	return c.OpenTCP(ctx, address)
}

// OpenUDP opens a UDP session on the current connection. It ends with the
// connection; the caller opens a new one after a reconnect.
func (s *Session) OpenUDP() (*UDPSession, error) {
	c := s.client.Load()
	if c == nil {
		return nil, errReconnecting
	}
	return c.OpenUDP()
}

// UDPEnabled reports whether the server relays UDP on the first connection.
func (s *Session) UDPEnabled() bool { return s.udpEnabled }

// Done is closed only when the session failed for good or was closed.
func (s *Session) Done() <-chan struct{} { return s.done }

// PacketsReceived counts the QUIC packets received on every connection of
// the session. It never decreases.
func (s *Session) PacketsReceived() uint64 {
	s.retiredMu.Lock()
	total := s.retired.packets
	s.retiredMu.Unlock()
	if c := s.client.Load(); c != nil {
		total += c.connection.ConnectionStats().PacketsReceived
	}
	return monotonic(&s.floors.packets, total)
}

func monotonic(floor *atomic.Uint64, value uint64) uint64 {
	for {
		old := floor.Load()
		if value <= old {
			return old
		}
		if floor.CompareAndSwap(old, value) {
			return value
		}
	}
}

// NetworkChanged moves the connection to a socket on h's interface. It never
// blocks. It returns false when the session has ended or h cannot reach the
// server's address family; the caller then starts a new session.
func (s *Session) NetworkChanged(h netpath.Hint) bool {
	select {
	case <-s.done:
		return false
	default:
	}
	old := s.currentHint()
	known := s.hintKnown.Swap(true)
	s.hint.Store(&h)
	if !h.Available {
		s.watchdog.Pause()
		return true
	}
	s.watchdog.Resume()
	if remote := s.remote.Load(); remote != nil && !h.Supports(remote.Addr()) {
		return false
	}
	if known && old.SameInterface(h) {
		return true
	}
	if cancel := s.raceCancel.Load(); cancel != nil {
		(*cancel)()
	}
	post(s.netCh)
	return true
}

// Carrier returns "hy2", or "" while reconnecting.
func (s *Session) Carrier() string {
	if s.client.Load() == nil {
		return ""
	}
	return "hy2"
}

// RelayCoverLevel is always cover.Off: Hysteria 2 servers send no cover.
func (s *Session) RelayCoverLevel() cover.Level { return cover.Off }

// Counters returns the session's counters; padding and fallbacks are not
// counted (-1) and the keeper's datagrams count as cover sent.
func (s *Session) Counters() netpath.Counters {
	return netpath.Counters{
		PaddingBytesSent:     -1,
		PaddingBytesReceived: -1,
		CoverBytesSent:       int64(min(s.keeper.coverBytesSent(), 1<<63-1)),
		CoverBytesReceived:   0,
		CarrierReconnects:    s.reconnects.Load(),
		PathMigrations:       s.swaps.Load(),
		CarrierFallbacks:     -1,
	}
}

// WireStats reports the QUIC bytes on the network of every connection of the
// session and the current connection's RTT estimates (zero while
// reconnecting). ok is always true. It never blocks.
func (s *Session) WireStats() (sent, received uint64, smoothedRTT, minRTT time.Duration, ok bool) {
	s.retiredMu.Lock()
	sent, received = s.retired.sent, s.retired.received
	s.retiredMu.Unlock()
	if c := s.client.Load(); c != nil {
		stats := c.connection.ConnectionStats()
		sent += stats.BytesSent
		received += stats.BytesReceived
		smoothedRTT, minRTT = stats.SmoothedRTT, stats.MinRTT
	}
	return monotonic(&s.floors.sent, sent), monotonic(&s.floors.received, received), smoothedRTT, minRTT, true
}

// KeyExchange returns the TLS key exchange group of the current, or last,
// connection.
func (s *Session) KeyExchange() tls.CurveID {
	if c := s.client.Load(); c != nil {
		if curve := c.connection.ConnectionState().TLS.CurveID; curve != 0 {
			return curve
		}
	}
	return tls.CurveID(s.curve.Load())
}

// Close ends the session and its connection.
func (s *Session) Close() error {
	s.end(nil)
	if c := s.client.Swap(nil); c != nil {
		s.retire(c)
	}
	return nil
}
