// Package mobile exposes the VPN packet tunnel to iOS through gomobile.
package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"io"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/hy2"
	"github.com/yujielab/cuven-vpn/core/internal/ackthin"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shield"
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
	shapingNeural int64 = 1 // experimental shaping.Provable (DESIGN12 U1), the module's tables or the built-in ones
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
	// newShaperPolicy builds mode 1's policy. It returns an untyped nil on error, never a nil *Provable.
	newShaperPolicy = func() (cuventransport.SizePolicy, error) {
		p, err := shaping.NewProvable()
		if err != nil {
			return nil, err
		}
		return p, nil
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
	mu sync.Mutex
	// gcArmHeld: this engine holds the default GC arm (battery.go) until its Stop.
	gcArmHeld atomic.Bool
	state     engineState
	cancel    context.CancelFunc
	live      *session
	// payload counts inner packets for Stats; final is the last session's
	// carrier counters, kept at Stop.
	payload   payloadCounters
	tickets   sessionTickets   // session tickets kept across restarts (tickets.go)
	protocols protocolRegistry // this run's Solomon/Rome registration and switch state (protocol.go)
	// rootCtx is the run's context (Stop cancels it); drain is the old backend after a protocol switch, nil when
	// none; readWake interrupts a blocked ReadBatch (protocol.go).
	rome     romeState // Cuven Rome (rome.go)
	rootCtx  context.Context
	drain    atomic.Pointer[drainState]
	readWake atomic.Pointer[context.CancelFunc]
	final    wireTotals
	// level is the obfuscation level for the next start.
	level cover.Level
	// transport is the transport preference for the next StartWireGuard
	// with HTTPS/3: transportAuto, transportPreferTCP or
	// transportHTTPS3Only.
	transport int64
	// alternateEndpoints are the profile's alternate relay endpoints for the next start (SetAlternateEndpoints).
	alternateEndpoints []string
	// tunnelCC is the 隧道拥塞控制 choice for the next start (SetTunnelCC); auto is 自动's state when it is 3.
	tunnelCC int64
	auto     ccAuto
	// autoOn is set when a start runs 自动 (not in 高安全模式).
	autoOn atomic.Bool
	// smart is 智能's carrier engine (smart.go); smartHigh is the latest start's 高安全模式.
	smart     smartState
	smartHigh atomic.Bool
	// wakeRedial is the 唤醒后立即重连 switch (SetWakeRedial, DESIGN19 REL-B): off by default.
	wakeRedial atomic.Bool
	// inbound, when set by an attached Bypass, rewrites delivered packets in place (replies to forwarded DNS).
	inbound atomic.Pointer[func([]byte)]
	// shield, when set, holds the privacy shield's hooks (core/shield). Like inbound it outlives sessions; without
	// it every shield slot passes.
	shield atomic.Pointer[shieldSlot]
	// resolverAddrs are the shield resolver's addresses the system's DNS settings name (SetResolverAddresses,
	// mobile/resolver.go); every session's packet policy drops them (DESIGN13 I7). Guarded by mu.
	resolverAddrs resolverAddresses
	// dialFirst is SetDialFirst (mobile/dialfirst.go, D17-A2b): it applies from the next Hysteria 2 session.
	dialFirst atomic.Bool
	// prior is what the start prior (DESIGN12 U4) needs at CarrierPriorRecord: the network the WireGuard session
	// started on, its caches and its start.
	prior startPrior
}

func (e *Engine) rewriteInbound(packet []byte) {
	if hook := e.inbound.Load(); hook != nil {
		(*hook)(packet)
	}
}

// shieldSlot holds the shield's hooks for the atomic pointer.
type shieldSlot struct{ hooks shield.Hooks }

// setShield attaches the shield's hooks to the packet path, or detaches them with nil. The exported SetShield of
// D13-CORE-INT calls it (DESIGN13 §3.3).
func (e *Engine) setShield(hooks shield.Hooks) {
	if hooks == nil {
		e.shield.Store(nil)
		return
	}
	e.shield.Store(&shieldSlot{hooks: hooks})
}

// shieldHooks returns the attached hooks, or nil.
func (e *Engine) shieldHooks() shield.Hooks {
	if slot := e.shield.Load(); slot != nil {
		return slot.hooks
	}
	return nil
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
	// ackthin, when set, thins the device's pure TCP acknowledgments before they are encrypted (DESIGN14 P7, X8);
	// nil sends every packet.
	ackthin *ackthin.Thinner
	// shaper is the provable size shaper of mode 1, for Stats; nil otherwise.
	shaper shaperStatsSource
	// cc is the tunnel's controllers for Stats (watchCC); nil when the tunnel does not report them.
	cc atomic.Pointer[ccSnapshot]
	// synedit is the segment slot (DESIGN17 D17-A5, REGISTRY §10); nil passes every packet.
	synedit segmentEditor
	// cancel ends the session's own context (a protocol switch's backend); nil when it is the run's.
	cancel context.CancelFunc
	// rctx is the context ReadBatch reads with while a protocol switch is possible: made once, replaced only after
	// a wake cancelled it. blocked is set while ReadBatch waits on this session.
	rctx    atomic.Pointer[readContext]
	blocked atomic.Bool
}

type readContext struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// readContext returns the session's read context, a new one after a wake.
func (s *session) readContext() *readContext {
	if rc := s.rctx.Load(); rc != nil && rc.ctx.Err() == nil {
		return rc
	}
	ctx, cancel := context.WithCancel(s.ctx)
	rc := &readContext{ctx, cancel}
	s.rctx.Store(rc)
	return rc
}

// wake interrupts ReadBatch while it waits on this session; nothing when it does not.
func (s *session) wake() {
	if !s.blocked.Load() {
		return
	}
	if rc := s.rctx.Load(); rc != nil {
		rc.cancel()
	}
}

// segmentEditor fills the synedit slot (edge, core/internal/synedit): it may lower the MSS option of a TCP SYN in
// place, on the way out (device SYNs) and on the way in (SYN-ACKs to the device). It never drops a packet or changes
// its length.
type segmentEditor interface {
	Outbound(packet []byte)
	Inbound(packet []byte)
}

// ackThinning turns on D14-P7's ACK thinning for the WireGuard carriers of sessions started afterwards. It stays off
// until its device gate (inner ACK batches on iOS) has run. Nothing sets it yet: WP-APP's core/mobile/experimental.go
// (same package) is to call ackThinning.Store from its 实验性功能 switch. A change applies from the next session.
var ackThinning atomic.Bool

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
	// resolver holds the shield resolver's addresses while a resolver stage serves: packets to them never enter
	// the tunnel, in every mode, with or without a shield (DESIGN13 I7). D13-CORE-INT sets it; empty, it drops
	// nothing.
	resolver resolverAddresses
}

// resolverAddresses are the shield resolver's addresses: r4 in 198.19.255.0/24 and r6 in the tunnel's ULA prefix
// (DESIGN13 §3.4). The zero value holds none.
type resolverAddresses struct {
	v4         [4]byte
	v6         [16]byte
	has4, has6 bool
	// any is has4 || has6: the one field the per-packet check reads while no resolver serves.
	any bool
}

// newResolverAddresses returns the addresses r4 and r6; an invalid or wrong-family address is left out.
func newResolverAddresses(r4, r6 netip.Addr) resolverAddresses {
	var r resolverAddresses
	if r4.Is4() {
		r.v4, r.has4 = r4.As4(), true
	}
	if r6.Is6() && !r6.Is4In6() {
		r.v6, r.has6 = r6.As16(), true
	}
	r.any = r.has4 || r.has6
	return r
}

// drops reports whether packet is addressed to the resolver, including r4 written as an IPv4-mapped IPv6 address.
// It inlines to one test while no resolver serves.
func (r *resolverAddresses) drops(packet []byte) bool { return r.any && r.match(packet) }

func (r *resolverAddresses) match(packet []byte) bool {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return r.has4 && [4]byte(packet[16:20]) == r.v4
	case len(packet) >= 40 && packet[0]>>4 == 6:
		dst := [16]byte(packet[24:40])
		if r.has6 && dst == r.v6 {
			return true
		}
		return r.has4 && netip.AddrFrom16(dst).Unmap() == netip.AddrFrom4(r.v4)
	}
	return false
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
func NewEngine() *Engine {
	quiet()
	return &Engine{level: cover.Balanced, tunnelCC: newEngineTunnelCC()}
}

// defaultTunnelCC is a new engine's congestion control (the switch: tunnelCCNewReno restores the old default).
var defaultTunnelCC = tunnelCCAuto

// newEngineTunnelCC merges the two switches (merge r16-shield × r16-decide): defaultTunnelCC, unless the Solomon
// push's pushAutoCC is off (NewReno).
func newEngineTunnelCC() int64 {
	if pushTunnelCC() == tunnelCCNewReno {
		return tunnelCCNewReno
	}
	return defaultTunnelCC
}

// SetAlternateEndpoints records the Solomon profile's alternate relay endpoints for the next start: numeric
// "host:port" addresses of the same relay identity and keys (a second IP on the same server, or a second server that
// shares the key), separated by commas, spaces or newlines. They are used only while 备用服务器地址 is on
// (实验性功能), and only when the primary endpoint looks IP-blocked; entries that are not numeric are ignored. An
// empty list (the default) gives none.
func (e *Engine) SetAlternateEndpoints(list string) error {
	quiet()
	alternates := strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != engineIdle {
		return errEngineUsed
	}
	e.alternateEndpoints = alternates
	return nil
}

// SetObfuscationLevel selects the traffic obfuscation for the next Start or
// StartWireGuard: 0 off, 1 balanced, 2 strong. A new engine uses 1. It returns an error
// for other values and once the engine has started.
func (e *Engine) SetObfuscationLevel(level int64) error {
	quiet()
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
	quiet()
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
	quiet()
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

// hy2TunnelOptions are the next Hysteria 2 session's packet pipeline options; DialFirst is SetDialFirst's (D17-A2b).
func (e *Engine) hy2TunnelOptions(mtu int64, blockLAN bool) tunnel.Options {
	return tunnel.Options{MTU: uint32(mtu), BlockLAN: blockLAN, DialFirst: e.dialFirst.Load()}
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
	quiet()
	if receiveBytesPerSecond < 0 {
		return errInvalidRate
	}
	pin, err := parseCertificatePin(certificatePin)
	if err != nil {
		return err
	}
	policy := packetPolicy{blockPlainDNS: highSecurity}
	level := e.obfuscationLevel()
	options := e.hy2TunnelOptions(mtu, blockLAN)
	caches := cachesFor("cuven/hy2", []byte(address), []byte(serverName), pin, secretDigest(auth))
	return e.startCarrier(carrierHY2, mtu, policy, nil, func(ctx context.Context) (packetTunnel, io.Closer, error) {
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
		}, options)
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
// default bucket padding, 1 for the experimental provable size channel
// (报文大小整形, DESIGN12 U1), which fails the start when its tables (the
// shaper module's, else the built-in ones) cannot be loaded; it never falls
// back to bucket padding.
func (e *Engine) StartWireGuard(endpoint, privateKey, peerPublicKey, presharedKey, transportKey string, mtu int64, blockLAN, highSecurity, https3 bool, serverName, certificatePin string, shaping int64) error {
	quiet()
	p := solomonParams{endpoint, privateKey, peerPublicKey, presharedKey, transportKey, mtu, blockLAN, highSecurity,
		https3, serverName, certificatePin, shaping}
	spec, err := e.solomonSpec(p)
	if err != nil {
		return err
	}
	if err := e.startCarrier(spec.carrier, spec.mtu, spec.policy, spec.shaper, spec.open); err != nil {
		return err
	}
	e.protocols.started(ProtocolSolomon, &p, nil)
	return nil
}

// backendSpec is one protocol's backend, ready to open: StartWireGuard's and StartRome's, and a switch's.
type backendSpec struct {
	// blockLAN and highSecurity are the flags it runs with (a switch keeps the run's strictest).
	blockLAN, highSecurity bool
	carrier                string
	mtu                    int64
	policy                 packetPolicy
	shaper                 shaperStatsSource
	open                   func(context.Context) (packetTunnel, io.Closer, error)
}

// solomonSpec is StartWireGuard's backend for p.
func (e *Engine) solomonSpec(p solomonParams) (backendSpec, error) {
	endpoint, privateKey, peerPublicKey, presharedKey, transportKey := p.endpoint, p.privateKey, p.peerPublicKey,
		p.presharedKey, p.transportKey
	mtu, blockLAN, highSecurity, https3 := p.mtu, p.blockLAN, p.highSecurity, p.https3
	serverName, certificatePin, shaping := p.serverName, p.certificatePin, p.shaping
	e.mu.Lock()
	alternates := slices.Clone(e.alternateEndpoints)
	e.mu.Unlock()
	pin, err := parseCertificatePin(certificatePin)
	if err != nil {
		return backendSpec{}, err
	}
	sizePolicy, err := selectSizePolicy(shaping)
	if err != nil {
		return backendSpec{}, err
	}
	// The mode (solomon_mode.go): mode.high carries 高安全's exclusions; without SetSolomonMode it is highSecurity.
	mode := effectiveSolomonMode(highSecurity)
	policy := packetPolicy{blockLAN: blockLAN, blockPlainDNS: mode.strictPolicy, filterInbound: mode.strictPolicy}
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
	e.useTicketCaches(caches, mode.high)
	e.notePriorStart(https3, caches.wg)
	shaper, _ := sizePolicy.(shaperStatsSource)
	tunnelCC, ccChooser := e.tunnelCCConfig(mode.high)
	applyShaperCost(sizePolicy)
	termOn, termMode := tcpTermConfig(https3, mode.high)
	flowFair := flowFairQueue.Load()
	lossRepair, flowDup := pushLossFeatures(https3, mode.high)
	// Only 高安全 asks for rc. Legacy 智能 starts have both high and smart set.
	reliableDownload := https3 && mode.high && !mode.smart && !wg.BuiltinOff("rc")
	reliableGated := reliableGatedConfig(https3, mode)
	pq := pqForwardConfig(https3, mode)
	return backendSpec{blockLAN: blockLAN, highSecurity: highSecurity, carrier: carrier, mtu: mtu, policy: policy, shaper: shaper, open: func(ctx context.Context) (packetTunnel, io.Closer, error) {
		stack, err := openWireGuard(ctx, wg.Config{
			Endpoint:           endpoint,
			AlternateEndpoints: alternates,
			PrivateKey:         privateKey,
			PeerPublicKey:      peerPublicKey,
			PresharedKey:       presharedKey,
			TransportKey:       transportKey,
			HTTPS3:             https3,
			ServerName:         serverName,
			CertificatePin:     pin,
			SizePolicy:         sizePolicy,
			Carriers:           carriers,
			Hint:               currentHint(),
			SessionCaches:      caches.wg,
			Obfuscation:        level,
			TunnelCC:           tunnelCC,
			CCChooser:          ccChooser,
			// TCP 加速 (experimental_tcpterm.go): 标准模式 only. ExperimentalSet keeps the switch off in 高安全模式 and
			// 智能模式; the mode is checked here as well, so the engine never asks for trm there.
			TCPTermination: termOn,
			// UDP 加速 (experimental_udpterm.go): only with TCP 加速 in effect, never 优先 TCP; the row or the lab's env.
			UDPTermination: udpTermConfig(termOn, e.transportPreference()),
			Mode:           termMode,
			// The speculative first flight (speculative.go): only with TCP 加速 in effect and the app's word.
			RelayGrantedSpeculative: speculativeConfig(termOn),
			// Page-load latency (flowstart_switch.go): flow-start priority, on by default.
			FlowFairQueue: flowFair,
			// Solomon push (push_defaults.go): loss repair and flow-start duplication in 标准.
			LossRepair:       lossRepair,
			FlowDuplication:  flowDup,
			ReliableDownload: reliableDownload,
			ReliableGated:    reliableGated,
			// 确认包整形 (experimental_ackshape.go): 标准模式 only, unless "no-ack-shape".
			NoACKShape: !ackShapeOn(mode.high),
			// 后量子前向安全 (experimental_pqforward.go): built in on HTTPS/3 when the relay grants pqr.
			PQPresharedKeyRotation: pq.rotation,
			RawUDPPostQuantum:      pq.rawUDP,
			PQInCarrierOnly:        pq.inCarrierOnly,
			PQRotateAlongside:      pq.alongside,
			PQEarlyIfGranted:       pq.earlyIfGranted,
		}, int(mtu))
		if err != nil {
			return stack, nil, err
		}
		// CUVEN_R18_PROCS (solomon_procs.go): nil, as before, when unset.
		if procs := solomonProcsAcquire(); procs != nil {
			return stack, procs, nil
		}
		return stack, nil, nil
	}}, nil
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

// shaperCost is implemented by *shaping.Provable: Low Data Mode makes it
// exactly default padding; an expensive path halves the rate at which its
// padding budget earns (β/2), so credit earned before still spends (DESIGN12
// U1, ROADMAP16 §1.7 #33).
type shaperCost interface {
	SetLowDataMode(on bool)
	SetExpensivePath(on bool)
}

// pathCost is the latest cost of the device's path, for every engine of the
// process: netpath.FlagExpensive and netpath.FlagConstrained bits from
// NetworkChanged (available paths only) or PathCostChanged; -1 before any.
var pathCost = func() *atomic.Int64 { var c atomic.Int64; c.Store(-1); return &c }()

// costFlags are the bits of a path's flags that pathCost keeps.
const costFlags = netpath.FlagExpensive | netpath.FlagConstrained

// applyShaperCost sets a shaper's cost switches from the latest path cost.
// Before any report it changes nothing (both start off).
func applyShaperCost(policy any) {
	cost, ok := policy.(shaperCost)
	flags := pathCost.Load()
	if !ok || flags < 0 {
		return
	}
	cost.SetLowDataMode(flags&netpath.FlagConstrained != 0)
	cost.SetExpensivePath(flags&netpath.FlagExpensive != 0)
}

// PathCostChanged reports the cost of the device's path alone, the
// NetworkChanged flags argument (FlagExpensive 1, FlagConstrained 2; other
// bits are ignored): for a Low Data Mode or expensive-path change the app
// sees while the tunnel connects or reconnects, or with no other change of
// path. It applies to the size shaper only, on the running connection at once
// and at the next start; cover traffic and the carrier follow NetworkChanged
// alone. It never blocks.
func (e *Engine) PathCostChanged(flags int64) {
	quiet()
	pathCost.Store(flags & costFlags)
	e.mu.Lock()
	if e.live != nil && e.live.shaper != nil {
		applyShaperCost(e.live.shaper)
	}
	e.mu.Unlock()
}

// selectSizePolicy maps StartWireGuard's shaping mode to a size policy. A nil
// policy selects cuventransport.DefaultSizePolicy. The shaper is opt-in, so it
// is never replaced by the default policy when its tables cannot be loaded
// (SPEC11: the connection fails instead).
func selectSizePolicy(mode int64) (cuventransport.SizePolicy, error) {
	switch mode {
	case shapingBucket:
		return nil, nil
	case shapingNeural:
		policy, err := newShaperPolicy()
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
	return e.startCarrier("", mtu, policy, nil, open)
}

// startCarrier is start with the carrier name that Stats reports and the
// size shaper whose counters it reports (nil for none).
func (e *Engine) startCarrier(carrier string, mtu int64, policy packetPolicy, shaper shaperStatsSource, open func(context.Context) (packetTunnel, io.Closer, error)) error {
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
	e.rootCtx = ctx
	policy.resolver = e.resolverAddrs
	e.mu.Unlock()
	trackEngine(e)

	// Set once, so a limit the host app chose later is not overwritten.
	memoryLimitOnce.Do(func() { debug.SetMemoryLimit(memoryLimit) })
	e.holdDefaultGCArm() // COST-B by default (battery.go)

	// The session's own context, under the run's: a protocol switch closes this backend alone (protocol.go).
	sctx, scancel := context.WithCancel(ctx)
	stack, transport, err := open(sctx)
	if err != nil {
		scancel()
		e.Stop()
		return err
	}
	live := e.newSession(sctx, carrier, mtu, policy, shaper, stack, transport)
	live.cancel = scancel

	e.mu.Lock()
	if e.state == engineStopped {
		e.mu.Unlock()
		live.close()
		return context.Canceled
	}
	e.live = live
	e.state = engineRunning
	// A path reported during the handshake reached no session: apply the
	// latest one now. NetworkChanged also applies under e.mu, so whichever
	// runs last applies the latest report.
	if live.shaper != nil {
		applyShaperCost(live.shaper)
	}
	e.mu.Unlock()
	e.watchSession(live, stack, carrier)
	return nil
}

// newSession builds the session for an opened stack and transport (startCarrier, and a protocol switch's new backend).
func (e *Engine) newSession(ctx context.Context, carrier string, mtu int64, policy packetPolicy, shaper shaperStatsSource,
	stack packetTunnel, transport io.Closer) *session {
	live := &session{ctx: ctx, transport: transport, tunnel: stack, mtu: int(mtu), policy: policy, shaper: shaper}
	live.attachWireStats(carrier)
	// Burst blunting watches the inner flows of Cuven WG only; it times
	// SYN to SYN-ACK at the strong level.
	if observer, ok := stack.(flowObserver); ok && carrier != carrierHY2 && carrier != carrierRome {
		level := e.obfuscationLevel()
		live.flows = newFlowDetector(level, level == cover.Strong, observer)
	}
	if policy.filterInbound {
		live.inbound = newInboundFilter(maxTrackedFlows)
	}
	if ackThinning.Load() && carrier != carrierHY2 && carrier != carrierRome {
		live.ackthin = &ackthin.Thinner{}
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
	return live
}

// watchSession starts a running session's background work (receive sampling, CC reports, 智能, 自动).
func (e *Engine) watchSession(live *session, stack packetTunnel, carrier string) {
	if live.received != nil {
		crash.Go("mobile/engine:688 live.sampleReceived", func() { live.sampleReceived(receiveSampleInterval) })
	}
	if reporter, ok := stack.(ccReporter); ok && carrier == carrierHTTPS3 {
		crash.Go("mobile/engine:691 watchCC", func() { watchCC(live, reporter) })
	}
	e.startSmart(live, stack, e.smartHigh.Load())
	if viewer, ok := stack.(throttleViewer); ok && carrier == carrierHTTPS3 && e.autoOn.Load() {
		crash.Go("mobile/engine:694 e.feedAuto", func() { e.feedAuto(live, viewer) })
	}
}

// WriteBatch injects up to 64 raw packets encoded as big-endian uint16 length
// followed by the packet bytes. It validates the framing before injecting
// packets, and drops packets the session policy rejects.
func (e *Engine) WriteBatch(batch []byte) error {
	quiet()
	live := e.current()
	if live == nil {
		return errEngineInactive
	}

	var packets [maxBatchPackets][]byte
	count, err := decodeBatch(batch, live.mtu, &packets)
	if err != nil {
		return err
	}
	return e.writeRouted(live, packets[:count], originDevice)
}

// writeRouted is writeFrom with a protocol switch's drain: the flows in progress at the switch go to the old backend,
// everything else to live (protocol.go). It notes the device's flows for a later switch.
func (e *Engine) writeRouted(live *session, packets [][]byte, origin packetOrigin) error {
	e.noteOutbound(packets)
	d := e.drain.Load()
	if d == nil {
		return e.writeFrom(live, packets, origin)
	}
	var oldBuf, newBuf [maxBatchPackets][]byte
	oldOut, newOut := d.routeOutbound(packets, oldBuf[:0], newBuf[:0])
	if len(oldOut) > 0 {
		_ = e.writeFrom(d.old, oldOut, origin) // a closing backend's error is not the engine's
	}
	if len(newOut) == 0 {
		return nil
	}
	return e.writeFrom(live, newOut, origin)
}

// packetOrigin says where outbound packets come from, which decides the slots they pass.
type packetOrigin uint8

const (
	// originDevice: the device, through WriteBatch or the exemption layer.
	originDevice packetOrigin = iota
	// originForwardedDNS: DNS queries the exemption resolver forwards to the profile's DNS server. They skip only
	// the block on plain DNS, which exists for apps that bypass the system resolver.
	originForwardedDNS
	// originCore: the core's own client stack (the shield resolver's upstream connections). The policy and
	// connection tracking apply; Intercept and the gates do not.
	originCore
)

// writePackets sends decoded device packets; forwardedDNS marks the exemption resolver's forwarded queries.
func (e *Engine) writePackets(live *session, packets [][]byte, forwardedDNS bool) error {
	origin := originDevice
	if forwardedDNS {
		origin = originForwardedDNS
	}
	return e.writeRouted(live, packets, origin)
}

// writeCore sends packets of the core's own client stack into the tunnel (DESIGN13 §2.1, D13-RESOLVE).
func (e *Engine) writeCore(packets [][]byte) error {
	live := e.current()
	if live == nil {
		return errEngineInactive
	}
	return e.writeRouted(live, packets, originCore)
}

// writeFrom runs the outbound slots in the order ROADMAP16 decision 7 fixes, and sends what is left:
//
//	Intercept → packet policy (drops the resolver's addresses) → shield Outbound → synedit → connection tracking →
//	flow detector → ACK thinning → tunnel
//
// Empty slots pass every packet. Later lanes fill them (D13-CORE-INT the shield, X8 ACK thinning) without moving them.
func (e *Engine) writeFrom(live *session, packets [][]byte, origin packetOrigin) error {
	var hooks shield.Hooks
	if origin != originCore {
		hooks = e.shieldHooks()
	}
	allowed := packets[:0]
	for _, packet := range packets {
		if hooks != nil && hooks.Intercept(packet) {
			continue
		}
		if !live.policy.allowsForwarded(packet, origin == originForwardedDNS) {
			continue
		}
		if hooks != nil && hooks.Outbound(packet) == shield.Drop {
			continue
		}
		if live.synedit != nil {
			live.synedit.Outbound(packet)
		}
		allowed = append(allowed, packet)
	}
	// Track flows before sending, so a fast reply cannot precede its flow.
	if live.inbound != nil {
		live.inbound.recordOutbound(allowed)
	}
	live.flows.outbound(allowed)
	if live.ackthin != nil {
		allowed = live.ackthin.Thin(allowed)
	}
	var sent, sentBytes int64
	write := live.tunnel.WritePacket
	if p, ok := live.tunnel.(priorityWriter); ok && origin != originDevice {
		// The core's resolver and forwarded DNS: every packet rides the uplink's flow-start lane (flowstart_switch.go).
		write = p.WritePriorityPacket
	}
	for _, packet := range allowed {
		if err := write(packet); err != nil {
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
	if sent > 0 {
		procsNote() // Rome's procs=auto governor samples only while packets flow (rome_procs_auto.go)
	}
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
	case p.resolver.drops(packet):
		return false
	default:
		return true
	}
}

// ReadBatch blocks for one packet, then drains immediately available packets
// up to the batch limit. A single native reader preserves packet order.
// Packets the inbound slots drop are skipped; the batch is never empty.
//
// ReadBatch and WriteBatch return an error once the connection has failed,
// and the caller should then Stop the engine and connect a new one. The
// transports replace a dead carrier, QUIC connection or socket by themselves
// first; a connection fails when no replacement could be connected for 20 s
// while a network was usable, when the HY2 server rejects the credential, or
// when the WireGuard peer completed no handshake for 200 s.
func (e *Engine) ReadBatch() ([]byte, error) {
	quiet()
	var packets [maxBatchPackets][]byte
	// release marks the packets read from live's tunnel (a drain's are copies).
	var release [maxBatchPackets]bool
	count := 0
	var live *session
	for count == 0 {
		live = e.current()
		if live == nil {
			return nil, errEngineInactive
		}
		if d := e.drain.Load(); d != nil {
			select {
			case packet := <-d.in:
				if e.deliver(d.old, packet) {
					packets[0] = packet
					count = 1
				}
				continue
			default:
			}
		}
		packet, err := e.readLive(live)
		if err != nil {
			if errors.Is(err, errReadWoken) {
				continue
			}
			return nil, err
		}
		if e.deliver(live, packet) {
			packets[0], release[0] = packet, true
			count = 1
		}
	}
	size := packetHeaderLen + len(packets[0])
	d := e.drain.Load()
	for polled := 0; count < len(packets) && polled < maxPolledPackets; polled++ {
		from, packet := live, live.tunnel.TryReadPacket()
		if packet == nil && d != nil {
			select {
			case packet = <-d.in:
				from = d.old
			default:
			}
		}
		if packet == nil {
			break
		}
		if !e.deliver(from, packet) {
			continue
		}
		packets[count], release[count] = packet, from == live
		count++
		size += packetHeaderLen + len(packet)
	}
	batch := make([]byte, 0, size)
	for _, packet := range packets[:count] {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
		batch = append(batch, packet...)
	}
	// The packets are copied into the batch: their buffers go back to the tunnel's pool (core/wg H4).
	if r, ok := live.tunnel.(packetReleaser); ok {
		for i, packet := range packets[:count] {
			if release[i] {
				r.ReleasePacket(packet)
			}
		}
	}
	e.payload.addReceived(int64(count), int64(size-count*packetHeaderLen))
	return batch, nil
}

// errReadWoken is a read interrupted to look at a protocol switch (never returned by ReadBatch).
var errReadWoken = errors.New("read woken")

// readLive blocks for live's next packet. While a protocol switch is possible it can be woken (session.wake): a new
// session, or the old backend's packets, are then read instead. It allocates nothing in steady state.
func (e *Engine) readLive(live *session) ([]byte, error) {
	if !e.protocols.tracking.Load() && e.drain.Load() == nil {
		return live.tunnel.ReadPacket(live.ctx)
	}
	rc := live.readContext()
	live.blocked.Store(true)
	if d := e.drain.Load(); d != nil && len(d.in) > 0 || e.current() != live {
		live.blocked.Store(false)
		return nil, errReadWoken // a wake before the store above
	}
	packet, err := live.tunnel.ReadPacket(rc.ctx)
	live.blocked.Store(false)
	if err != nil && live.ctx.Err() == nil && (rc.ctx.Err() != nil || e.current() != live) {
		return nil, errReadWoken // woken, or the session was replaced and closed under the read
	}
	return packet, err
}

// packetReleaser is a tunnel whose read packets can be handed back for reuse once copied (core/wg Tunnel).
type packetReleaser interface{ ReleasePacket([]byte) }

// deliver runs the inbound slots in the order ROADMAP16 decision 7 fixes and reports whether packet goes to the
// device:
//
//	inbound filter → shield Divert (the core stack's replies) → synedit → flow detector → shield Inbound →
//	exemption rewrite
//
// Empty slots pass every packet; D13-CORE-INT fills the shield's.
func (e *Engine) deliver(live *session, packet []byte) bool {
	if !live.admit(packet) {
		return false
	}
	hooks := e.shieldHooks()
	if hooks != nil && hooks.Divert(packet) {
		return false
	}
	if live.synedit != nil {
		live.synedit.Inbound(packet)
	}
	live.flows.inbound(packet)
	if hooks != nil && hooks.Inbound(packet) == shield.Drop {
		return false
	}
	e.rewriteInbound(packet)
	return true
}

// Stop cancels startup and pending packet reads, then closes the transport and
// packet stack. Once stopped, the engine cannot be restarted.
func (e *Engine) Stop() {
	quiet()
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
	untrackEngine(e)
	e.releaseDefaultGCArm()

	if cancel != nil {
		cancel()
	}
	if live != nil {
		live.close()
	}
	e.endDrain() // a protocol switch's old backend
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
	quiet()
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
	if s.cancel != nil {
		defer s.cancel()
	}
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
