// Package mobile exposes the VPN packet tunnel to iOS through gomobile.
package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/hy2"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const (
	maxBatchPackets = 64
	// maxPolledPackets bounds how many queued packets one ReadBatch inspects
	// after the first, so a flood the inbound filter drops cannot hold a
	// batch back indefinitely.
	maxPolledPackets = 4 * maxBatchPackets
	packetHeaderLen  = 2
	minMTU           = 1280
	maxMTU           = 9000
	// memoryLimit is the Go heap target inside the network extension, which
	// iOS terminates at about 50 MiB.
	memoryLimit = 32 << 20
)

// receiveSampleInterval is how often a running session reads its transport's
// count of received packets for IdleSeconds. An idle connection to a
// reachable server receives at least one packet every 4–14 s plus a round
// trip at level ≥ 1 on HTTPS/3; on TCP the kernel's ACKs of keepalives
// count. At level 0 it is the acknowledgment of a QUIC keep-alive PING about
// every 10 s on HY2 and the WireGuard HTTPS/3 carrier, or of a keep-alive
// probe on the WireGuard plain UDP carrier. IdleSeconds therefore stays
// below about 20 s while the server is reachable. Tests shorten it.
var receiveSampleInterval = 5 * time.Second

// Values of StartWireGuard's shaping parameter.
const (
	shapingBucket int64 = 0 // cuventransport.DefaultSizePolicy
	shapingNeural int64 = 1 // experimental shaping.Neural with the embedded model
)

// Values of SetTransportPreference (传输方式).
const (
	transportAuto       int64 = 0 // 自动: HTTPS/3 first, TCP when the core finds it better
	transportPreferTCP  int64 = 1 // 优先 TCP: TCP first, HTTPS/3 only when TCP fails
	transportHTTPS3Only int64 = 2 // 仅 HTTPS/3: never TCP
)

var (
	errEngineUsed       = errors.New("packet engine has already been used")
	errEngineInactive   = errors.New("packet engine is inactive")
	errInvalidBatch     = errors.New("invalid packet batch")
	errInvalidRate      = errors.New("HY2 receive rate must be nonnegative")
	errInvalidMTU       = errors.New("tunnel MTU must be between 1280 and 9000")
	errInvalidPin       = errors.New("certificate pin must be a SHA-256 fingerprint of 64 hexadecimal characters")
	errInvalidShaping   = errors.New("unknown traffic shaping mode")
	errInvalidLevel     = errors.New("obfuscation level must be 0, 1 or 2")
	errInvalidTransport = errors.New("transport preference must be 0, 1 or 2")
)

// These hooks let tests observe the transport configuration without a server.
var (
	dialHY2Session = hy2.DialSession
	openWireGuard  = func(ctx context.Context, cfg wg.Config, mtu int) (packetTunnel, error) {
		t, err := wg.Open(ctx, cfg, mtu)
		if err != nil {
			return nil, err
		}
		return t, nil
	}
	newNeuralPolicy = func() (cuventransport.SizePolicy, error) {
		n, err := shaping.NewNeural()
		if err != nil {
			return nil, err
		}
		return n, nil
	}
)

var memoryLimitOnce sync.Once

type engineState uint8

const (
	engineIdle engineState = iota
	engineStarting
	engineRunning
	engineStopped
)

// Engine owns one VPN session and its packet pipeline.
// Create a new engine for each connection attempt.
type Engine struct {
	mu     sync.Mutex
	state  engineState
	cancel context.CancelFunc
	live   *session
	// payload counts inner packets for Stats; final is the last session's
	// carrier counters, kept at Stop.
	payload payloadCounters
	final   wireTotals
	// level is the obfuscation level for the next start.
	level cover.Level
	// transport is the transport preference for the next StartWireGuard
	// with HTTPS/3: transportAuto, transportPreferTCP or
	// transportHTTPS3Only.
	transport int64
	// inbound, when set by an attached Bypass, rewrites delivered packets in place (replies to forwarded DNS).
	inbound atomic.Pointer[func([]byte)]
}

func (e *Engine) rewriteInbound(packet []byte) {
	if hook := e.inbound.Load(); hook != nil {
		(*hook)(packet)
	}
}

type session struct {
	ctx       context.Context
	transport io.Closer
	tunnel    packetTunnel
	mtu       int
	policy    packetPolicy
	// inbound is nil unless the policy filters inbound packets.
	inbound *inboundFilter
	// received counts packets from the server, or is nil when the
	// transport cannot count them. closed is closed when the connection
	// ends; nil means it is never reported.
	received func() uint64
	closed   <-chan struct{}
	clock    receiveClock
	// wire is nil when neither the transport nor the stack measures the
	// carrier. carrier and keyExchange are fixed when the session starts.
	wire        wireStatsSource
	carrier     string
	keyExchange string
	// flows finds new inner flows for the obfuscation; nil at level 0.
	flows *flowDetector
}

// liveTransport is implemented by transports that report their connection's
// liveness: *hy2.Client and *wg.Tunnel.
type liveTransport interface {
	// PacketsReceived counts authenticated packets from the server and
	// never decreases.
	PacketsReceived() uint64
	// Done is closed when the connection can no longer carry traffic.
	Done() <-chan struct{}
}

type packetPolicy struct {
	blockLAN      bool
	blockPlainDNS bool
	// filterInbound admits inbound packets only for flows the device opened.
	filterInbound bool
}

type packetTunnel interface {
	WritePacket([]byte) error
	ReadPacket(context.Context) ([]byte, error)
	TryReadPacket() []byte
	Close() error
}

// NewEngine constructs an idle packet engine for the native tunnel provider.
// Its obfuscation level is 1 (balanced) until SetObfuscationLevel, and its
// transport preference 0 (automatic) until SetTransportPreference.
func NewEngine() *Engine { return &Engine{level: cover.Balanced} }

// SetObfuscationLevel selects the traffic obfuscation for the next Start or
// StartWireGuard: 0 off, 1 balanced, 2 strong. A new engine uses 1. It returns an error
// for other values and once the engine has started.
func (e *Engine) SetObfuscationLevel(level int64) error {
	if level < 0 || level > int64(cover.Strong) {
		return errInvalidLevel
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != engineIdle {
		return errEngineUsed
	}
	e.level = cover.Level(level)
	return nil
}

// RelayCoverLevel returns the level the server granted on the current connection: -1 when
// the engine is not running, 0 when the server sends no cover (an older Cuven relay,
// Hysteria 2, or level 0), else 1 or 2.
func (e *Engine) RelayCoverLevel() int64 {
	live := e.current()
	if live == nil || !live.running() {
		return -1
	}
	type coverReporter interface{ RelayCoverLevel() cover.Level }
	if reporter, ok := live.transport.(coverReporter); ok {
		return int64(reporter.RelayCoverLevel())
	}
	if reporter, ok := live.tunnel.(coverReporter); ok {
		return int64(reporter.RelayCoverLevel())
	}
	return 0
}

// obfuscationLevel returns the level chosen for the next start.
func (e *Engine) obfuscationLevel() cover.Level {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.level
}

// SetTransportPreference selects the carriers of the next StartWireGuard with HTTPS/3 (传输方式): 0 automatic, which
// starts on HTTPS/3 and lets the core move to TCP 443; 1 TCP first, which uses HTTPS/3 only when TCP fails; 2
// HTTPS/3 only, which never uses TCP. A new engine uses 0. Raw UDP profiles and Hysteria 2 ignore it. It returns an
// error for other values and once the engine has started.
func (e *Engine) SetTransportPreference(preference int64) error {
	if preference < transportAuto || preference > transportHTTPS3Only {
		return errInvalidTransport
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != engineIdle {
		return errEngineUsed
	}
	e.transport = preference
	return nil
}

// transportPreference returns the preference chosen for the next start.
func (e *Engine) transportPreference() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.transport
}

// preferredCarriers maps a transport preference to wg.Config.Carriers, in
// order of preference. Nil keeps the core's default, [HTTPS3, TCP] with
// HTTPS/3; raw UDP always uses its default.
func preferredCarriers(preference int64, https3 bool) []wg.Carrier {
	if !https3 {
		return nil
	}
	switch preference {
	case transportPreferTCP:
		return []wg.Carrier{wg.CarrierTCP, wg.CarrierHTTPS3}
	case transportHTTPS3Only:
		return []wg.Carrier{wg.CarrierHTTPS3}
	default:
		return nil
	}
}

// Start establishes the Hysteria 2 transport and initializes the IP stack.
// Stop may be called concurrently to cancel startup. The address includes the
// server port. certificatePin is empty or the SHA-256 fingerprint of the
// server's leaf certificate as 64 hexadecimal characters; colons and spaces
// are ignored. A pin alone authenticates the server: chain and host name are
// then not checked. Without one, the certificate must be trusted and valid
// for serverName.
// highSecurity rejects plaintext DNS. Destinations that tunnel.IsAlwaysBlocked
// reports are dropped in every mode, and blockLAN rejects the rest of the
// local ranges.
func (e *Engine) Start(address, auth, serverName, certificatePin string, receiveBytesPerSecond, mtu int64, requirePostQuantum, blockLAN, highSecurity bool) error {
	if receiveBytesPerSecond < 0 {
		return errInvalidRate
	}
	pin, err := parseCertificatePin(certificatePin)
	if err != nil {
		return err
	}
	policy := packetPolicy{blockPlainDNS: highSecurity}
	level := e.obfuscationLevel()
	caches := cachesFor("cuven/hy2", []byte(address), []byte(serverName), pin, secretDigest(auth))
	return e.startCarrier(carrierHY2, mtu, policy, func(ctx context.Context) (packetTunnel, io.Closer, error) {
		session, err := dialHY2Session(ctx, hy2.Config{
			Address:               address,
			Auth:                  auth,
			ServerName:            serverName,
			CertificatePin:        pin,
			ReceiveBytesPerSecond: uint64(receiveBytesPerSecond),
			RequirePostQuantum:    requirePostQuantum,
			Hint:                  currentHint(),
			SessionCache:          caches.tls,
			TokenStore:            caches.tokens,
			Obfuscation:           level,
		})
		if err != nil {
			return nil, nil, err
		}
		if !session.UDPEnabled() {
			_ = session.Close()
			return nil, nil, errors.New("the Hysteria 2 server must allow UDP for tunnel DNS")
		}
		// The IP stack rejects local destinations itself, with a reset or
		// an unreachable error instead of a silent drop.
		stack, err := tunnel.OpenRelay(ctx, tunnel.Relay{
			OpenTCP: session.OpenTCP,
			OpenUDP: func() (tunnel.UDPSession, error) {
				udp, err := session.OpenUDP()
				if err != nil {
					return nil, err
				}
				return udp, nil
			},
			Done: session.Done(),
		}, tunnel.Options{MTU: uint32(mtu), BlockLAN: blockLAN})
		if err != nil {
			_ = session.Close()
			return nil, nil, err
		}
		return stack, session, nil
	})
}

// StartWireGuard connects to the Cuven relay with version 3 envelopes and
// awaits the peer handshake. Keys are 32 bytes encoded as padded base64. An
// empty PSK omits it. HTTPS/3 authenticates the relay by its certificate:
// certificatePin (empty, or 64 hexadecimal characters with optional colons
// and spaces) requires HTTPS/3 and alone authenticates the relay's leaf
// certificate, without chain or host name checks, so a self-signed
// certificate works. Without a pin the certificate must be trusted and
// valid for serverName.
// highSecurity rejects plaintext DNS and drops inbound packets that belong to
// no flow the device opened. shaping selects the envelope padding: 0 for the
// default bucket padding, 1 for the experimental neural shaper, which fails
// the start if its model cannot be loaded.
func (e *Engine) StartWireGuard(endpoint, privateKey, peerPublicKey, presharedKey, transportKey string, mtu int64, blockLAN, highSecurity, https3 bool, serverName, certificatePin string, shaping int64) error {
	pin, err := parseCertificatePin(certificatePin)
	if err != nil {
		return err
	}
	sizePolicy, err := selectSizePolicy(shaping)
	if err != nil {
		return err
	}
	policy := packetPolicy{blockLAN: blockLAN, blockPlainDNS: highSecurity, filterInbound: highSecurity}
	carrier := carrierUDP
	if https3 {
		carrier = carrierHTTPS3
	}
	level := e.obfuscationLevel()
	carriers := preferredCarriers(e.transportPreference(), https3)
	label := "cuven/wg/udp"
	if https3 {
		label = "cuven/wg/https3"
	}
	caches := cachesFor(label, []byte(endpoint), []byte(serverName), pin, secretDigest(transportKey))
	return e.startCarrier(carrier, mtu, policy, func(ctx context.Context) (packetTunnel, io.Closer, error) {
		stack, err := openWireGuard(ctx, wg.Config{
			Endpoint:       endpoint,
			PrivateKey:     privateKey,
			PeerPublicKey:  peerPublicKey,
			PresharedKey:   presharedKey,
			TransportKey:   transportKey,
			HTTPS3:         https3,
			ServerName:     serverName,
			CertificatePin: pin,
			SizePolicy:     sizePolicy,
			Carriers:       carriers,
			Hint:           currentHint(),
			SessionCaches:  caches.wg,
			Obfuscation:    level,
		}, int(mtu))
		return stack, nil, err
	})
}

// parseCertificatePin decodes an empty pin to nil and otherwise requires a
// SHA-256 digest in hexadecimal, in either case, with ':' and ' ' ignored.
func parseCertificatePin(pin string) ([]byte, error) {
	if pin == "" {
		return nil, nil
	}
	var digits [2 * sha256.Size]byte
	count := 0
	for i := range len(pin) {
		switch c := pin[i]; c {
		case ':', ' ':
		default:
			if count == len(digits) {
				return nil, errInvalidPin
			}
			digits[count] = c
			count++
		}
	}
	if count != len(digits) {
		return nil, errInvalidPin
	}
	digest := make([]byte, sha256.Size)
	if _, err := hex.Decode(digest, digits[:]); err != nil {
		return nil, errInvalidPin
	}
	return digest, nil
}

// selectSizePolicy maps StartWireGuard's shaping mode to a size policy. A nil
// policy selects cuventransport.DefaultSizePolicy. The neural shaper is never
// replaced by the default policy when it cannot be loaded.
func selectSizePolicy(mode int64) (cuventransport.SizePolicy, error) {
	switch mode {
	case shapingBucket:
		return nil, nil
	case shapingNeural:
		policy, err := newNeuralPolicy()
		if err != nil {
			return nil, fmt.Errorf("experimental traffic shaper: %w", err)
		}
		if policy == nil {
			return nil, errors.New("experimental traffic shaper is unavailable")
		}
		return policy, nil
	default:
		return nil, errInvalidShaping
	}
}

func (e *Engine) start(mtu int64, policy packetPolicy, open func(context.Context) (packetTunnel, io.Closer, error)) error {
	return e.startCarrier("", mtu, policy, open)
}

// startCarrier is start with the carrier name that Stats reports.
func (e *Engine) startCarrier(carrier string, mtu int64, policy packetPolicy, open func(context.Context) (packetTunnel, io.Closer, error)) error {
	if mtu < minMTU || mtu > maxMTU {
		return errInvalidMTU
	}

	e.mu.Lock()
	if e.state != engineIdle {
		e.mu.Unlock()
		return errEngineUsed
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.state = engineStarting
	e.cancel = cancel
	e.mu.Unlock()

	// Set once, so a limit the host app chose later is not overwritten.
	memoryLimitOnce.Do(func() { debug.SetMemoryLimit(memoryLimit) })

	stack, transport, err := open(ctx)
	if err != nil {
		e.Stop()
		return err
	}
	live := &session{ctx: ctx, transport: transport, tunnel: stack, mtu: int(mtu), policy: policy}
	live.attachWireStats(carrier)
	// Burst blunting watches the inner flows of Cuven WG only; it times
	// SYN to SYN-ACK at the strong level.
	if observer, ok := stack.(flowObserver); ok && carrier != carrierHY2 {
		level := e.obfuscationLevel()
		live.flows = newFlowDetector(level, level == cover.Strong, observer)
	}
	if policy.filterInbound {
		live.inbound = newInboundFilter(maxTrackedFlows)
	}
	var count uint64
	if connection, ok := transport.(liveTransport); ok {
		live.received, live.closed = connection.PacketsReceived, connection.Done()
	} else if connection, ok := stack.(liveTransport); ok {
		live.received, live.closed = connection.PacketsReceived, connection.Done()
	}
	if live.received != nil {
		count = live.received()
	}
	live.clock.reset(time.Now(), count)

	e.mu.Lock()
	if e.state == engineStopped {
		e.mu.Unlock()
		live.close()
		return context.Canceled
	}
	e.live = live
	e.state = engineRunning
	e.mu.Unlock()
	if live.received != nil {
		go live.sampleReceived(receiveSampleInterval)
	}
	return nil
}

// WriteBatch injects up to 64 raw packets encoded as big-endian uint16 length
// followed by the packet bytes. It validates the framing before injecting
// packets, and drops packets the session policy rejects.
func (e *Engine) WriteBatch(batch []byte) error {
	live := e.current()
	if live == nil {
		return errEngineInactive
	}

	var packets [maxBatchPackets][]byte
	count, err := decodeBatch(batch, live.mtu, &packets)
	if err != nil {
		return err
	}
	return e.writePackets(live, packets[:count], false)
}

// writePackets sends decoded packets the session policy allows. forwardedDNS marks DNS queries the exemption
// resolver forwards to the profile's DNS server: they skip only the block on plain DNS, which exists for apps that
// bypass the system resolver.
func (e *Engine) writePackets(live *session, packets [][]byte, forwardedDNS bool) error {
	allowed := packets[:0]
	for _, packet := range packets {
		if live.policy.allowsForwarded(packet, forwardedDNS) {
			allowed = append(allowed, packet)
		}
	}
	// Track flows before sending, so a fast reply cannot precede its flow.
	if live.inbound != nil {
		live.inbound.recordOutbound(allowed)
	}
	live.flows.outbound(allowed)
	var sent, sentBytes int64
	for _, packet := range allowed {
		if err := live.tunnel.WritePacket(packet); err != nil {
			if !errors.Is(err, tunnel.ErrInvalidPacket) {
				e.payload.addSent(sent, sentBytes)
				return err
			}
			continue
		}
		sent++
		sentBytes += int64(len(packet))
	}
	e.payload.addSent(sent, sentBytes)
	return nil
}

// allows reports whether an outbound packet may enter the tunnel.
func (p packetPolicy) allows(packet []byte) bool { return p.allowsForwarded(packet, false) }

func (p packetPolicy) allowsForwarded(packet []byte, forwardedDNS bool) bool {
	switch {
	case tunnel.IsAlwaysBlockedPacket(packet):
		return false
	case p.blockLAN && tunnel.IsLANPacket(packet):
		return false
	case p.blockPlainDNS && !forwardedDNS && tunnel.RejectPlainDNS(packet):
		return false
	default:
		return true
	}
}

// ReadBatch blocks for one packet, then drains immediately available packets
// up to the batch limit. A single native reader preserves packet order.
// Packets the inbound filter drops are skipped; the batch is never empty.
//
// ReadBatch and WriteBatch return an error once the connection has failed,
// and the caller should then Stop the engine and connect a new one. The
// transports replace a dead carrier, QUIC connection or socket by themselves
// first; a connection fails when no replacement could be connected for 20 s
// while a network was usable, when the HY2 server rejects the credential, or
// when the WireGuard peer completed no handshake for 200 s.
func (e *Engine) ReadBatch() ([]byte, error) {
	live := e.current()
	if live == nil {
		return nil, errEngineInactive
	}

	var packets [maxBatchPackets][]byte
	count := 0
	for count == 0 {
		packet, err := live.tunnel.ReadPacket(live.ctx)
		if err != nil {
			return nil, err
		}
		if live.admit(packet) {
			live.flows.inbound(packet)
			e.rewriteInbound(packet)
			packets[0] = packet
			count = 1
		}
	}
	size := packetHeaderLen + len(packets[0])
	for polled := 0; count < len(packets) && polled < maxPolledPackets; polled++ {
		packet := live.tunnel.TryReadPacket()
		if packet == nil {
			break
		}
		if !live.admit(packet) {
			continue
		}
		live.flows.inbound(packet)
		e.rewriteInbound(packet)
		packets[count] = packet
		count++
		size += packetHeaderLen + len(packet)
	}
	batch := make([]byte, 0, size)
	for _, packet := range packets[:count] {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
		batch = append(batch, packet...)
	}
	e.payload.addReceived(int64(count), int64(size-count*packetHeaderLen))
	return batch, nil
}

// Stop cancels startup and pending packet reads, then closes the transport and
// packet stack. Once stopped, the engine cannot be restarted.
func (e *Engine) Stop() {
	e.mu.Lock()
	cancel, live := e.cancel, e.live
	if live != nil {
		// Keep the carrier counters readable; RTT is unknown once stopped.
		e.final = live.wireSnapshot()
		e.final.srttMillis, e.final.minRTTMillis = -1, -1
	}
	e.cancel = nil
	e.live = nil
	e.state = engineStopped
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if live != nil {
		live.close()
	}
}

// IdleSeconds returns the whole seconds since the last packet was received from the server
// over the current connection, or -1 when the engine is not running.
//
// The engine is not running before Start or StartWireGuard succeeds, after
// Stop, and once its connection has failed. Every authenticated packet
// counts, on every carrier the connection used, including QUIC
// acknowledgments of keep-alive PINGs or keeper datagrams on HY2 and the
// WireGuard HTTPS/3 carrier and the relay's acknowledgments of WireGuard
// health and keep-alive probes. An idle connection to a reachable server
// receives at least one packet every 4–14 s plus a round trip at level ≥ 1
// on HTTPS/3, about every 10 s at level 0, and on TCP the kernel's ACKs of
// keepalives count. Packets are counted every 5 s, so the value can be up to
// 5 s higher than the true idle time. Time spent asleep counts. IdleSeconds
// is cheap and does not block.
func (e *Engine) IdleSeconds() int64 {
	live := e.current()
	if live == nil {
		return -1
	}
	return live.idleSeconds()
}

func (e *Engine) current() *session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.live
}

// idleSeconds implements IdleSeconds for a running session.
func (s *session) idleSeconds() int64 {
	if s.ctx.Err() != nil {
		return -1
	}
	select {
	case <-s.closed:
		return -1
	default:
	}
	var now time.Time
	if s.received != nil {
		now = s.clock.sample(s.received)
	} else {
		now = time.Now()
	}
	return int64(s.clock.idle(now) / time.Second)
}

// sampleReceived updates the receive clock until the session ends.
func (s *session) sampleReceived(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.closed:
			return
		case <-ticker.C:
			s.clock.sample(s.received)
		}
	}
}

// receiveClock estimates when the last packet arrived from samples of a
// counter of received packets. A packet first counted by a sample arrived
// after the previous sample, so it is dated at that sample. The estimate can
// overstate the idle time by one sampling interval but does not hide a
// silent period, even when the device slept between two samples.
type receiveClock struct {
	mu       sync.Mutex
	count    uint64
	sampled  time.Time // When count was read.
	received time.Time // No later than the arrival of the latest counted packet.
}

func (c *receiveClock) reset(now time.Time, count uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count, c.sampled, c.received = count, now, now
}

// sample reads the clock and then the counter under the lock, so samples
// are ordered, and returns the time of the sample.
func (c *receiveClock) sample(count func() uint64) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.observeLocked(now, count())
	return now
}

func (c *receiveClock) observe(now time.Time, count uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.observeLocked(now, count)
}

func (c *receiveClock) observeLocked(now time.Time, count uint64) {
	// The counter never decreases; a smaller count is not a new packet.
	if count > c.count {
		c.count = count
		c.received = c.sampled
	}
	if now.After(c.sampled) {
		c.sampled = now
	}
}

// idle returns the larger of the monotonic and the wall-clock time since the
// estimated last packet. Go's monotonic clock stops while an iPhone sleeps,
// and the wall clock can be set back.
func (c *receiveClock) idle(now time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return max(now.Sub(c.received), now.Round(0).Sub(c.received.Round(0)), 0)
}

// admit reports whether an inbound packet may be delivered to the device.
func (s *session) admit(packet []byte) bool {
	return s.inbound == nil || s.inbound.admit(packet)
}

func (s *session) close() {
	if s.transport != nil {
		_ = s.transport.Close()
	}
	_ = s.tunnel.Close()
}

func decodeBatch(batch []byte, mtu int, packets *[maxBatchPackets][]byte) (int, error) {
	count := 0
	for len(batch) > 0 {
		if count == len(packets) || len(batch) < packetHeaderLen {
			return 0, errInvalidBatch
		}
		size := int(binary.BigEndian.Uint16(batch))
		batch = batch[packetHeaderLen:]
		if size == 0 || size > mtu || size > len(batch) {
			return 0, errInvalidBatch
		}
		packets[count] = batch[:size:size]
		count++
		batch = batch[size:]
	}
	return count, nil
}
