package wg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// datagramLimitLifetime is how long a learned QUIC datagram limit is kept
// before full-size envelopes are tried again, since path MTU discovery can
// raise the limit.
const datagramLimitLifetime = 30 * time.Second

// quicHandshakeIdle bounds a QUIC handshake that receives nothing.
const quicHandshakeIdle = 3 * time.Second

// The client's QUIC receive windows. They bound the relay's downstream
// DATAGRAM capsules, which the relay sends for envelopes that do not fit the
// datagram room (during path MTU discovery, and always on a path below
// 1426/1446 bytes) and drops when the window is full: at 64 KiB a slow-start
// burst of capsules lost 14–33 segments per run (hs throughput spec A).
//
// The transport parameters keep advertising quicAdvertisedStreamWindow and
// quicAdvertisedConnectionWindow (or the QUIC persona's values), so nothing a
// prober sees changes. The authorized CONNECT-UDP stream is then granted
// quicStreamWindow and quicConnectionWindow at once (quic-go patch 22),
// enough for the relay's in-flight capsule data up to a 2 MiB
// bandwidth-delay product (200 Mbit/s at 80 ms); quic-go grows them, up to the
// maximums, as the carrier reads faster than one window per RTT. The carrier
// reads capsules as they arrive and drops when its queue is full, so only data
// held behind a lost packet stays buffered: about the relay's congestion
// window, at most the connection maximum (REGISTRY §11).
const (
	quicAdvertisedStreamWindow     = 64 << 10
	quicAdvertisedConnectionWindow = 256 << 10
	quicStreamWindow               = 2 << 20
	quicMaxStreamWindow            = 4 << 20
	quicConnectionWindow           = quicStreamWindow + 512<<10
	quicMaxConnectionWindow        = quicMaxStreamWindow + 1<<20
)

// quicDataQueue and quicCoverQueue bound the envelopes waiting for the
// HTTPS/3 carrier's writer, as tcpDataQueue and tcpCoverQueue do for TCP.
// quicReceiveQueue holds received envelopes; a full queue drops.
const (
	quicDataQueue    = 1024
	quicCoverQueue   = 4
	quicReceiveQueue = 1024
)

// personaCaches resume the HTTP/3 carrier's QUIC persona handshake (uTLS,
// or cuventls in stage B), in memory only. They are kept apart from the TCP
// carrier's uTLS cache so TCP and QUIC tickets are never offered on each
// other's carrier.
type personaCaches struct {
	utls   utls.ClientSessionCache
	stageB chrometls.StageBCache // nil in builds without stage B
	// early remembers the relays' HTTP/3 SETTINGS for 快速恢复连接
	// (https3_early.go); it is only used without a persona.
	early *earlyMemory
}

func newPersonaCaches() personaCaches {
	return personaCaches{
		utls:   utls.NewLRUClientSessionCache(sessionCacheSize),
		stageB: chrometls.NewStageBCache(sessionCacheSize),
		early:  newEarlyMemory(),
	}
}

type https3Options struct {
	// innerIdle and innerWait are the tunnel's idle state for samplers that must not wake an idle tunnel (R21
	// mobile-10, careful_resume.go): innerIdle reports local idle, innerWait blocks until an inner packet (false
	// when done closes). nil: the sampler never parks.
	innerIdle func() bool
	innerWait func(done <-chan struct{}) bool
	// innerPark, when set, is innerWait that also returns at each keepalive the tunnel sends (inner false).
	innerPark func(done <-chan struct{}) (inner, ok bool)
	// ackDecimation is quic-go patch 28 for this carrier (Config.QUICAckDecimation or SetQUICAckDecimation).
	ackDecimation bool
	// trm reports whether the tunnel wants TCP-TERM now (标准 and Config.TCPTermination); nil: never.
	trm func() bool
	// gated: the tunnel asked for gated reliable carriage (Config.ReliableGated, gated.go).
	gated bool
	// flight, when set, runs once the 1-RTT CONNECT-UDP request and its capsules have been written, before the
	// relay's answer (the speculative first flight, tcpterm_speculative.go). The function it returns takes the
	// request's outcome: the carrier, or nil when it failed.
	flight func(*https3Pending) func(*https3Carrier)
	// junk sends netpath.DialQUICJunk's random datagram before the first Initial (Config.InitialJunk).
	junk bool
	// headStart is the race's head start for TCP (carrierManager.headStart): the 快速恢复连接 liveness bound on a
	// network without an RTT sample for the relay. Nil: minHeadStart.
	headStart  func() time.Duration
	endpoint   netip.AddrPort
	authority  string
	serverName string
	roots      *x509.CertPool
	pin        []byte
	relayKey   []byte
	policy     cuventransport.SizePolicy
	hint       netpath.Hint
	// idleTimeout and keepAlive configure dead-path detection; see
	// healthConfig.quicIdle. keepAlive is zero when the obfuscation sends
	// the keepalives.
	idleTimeout time.Duration
	keepAlive   time.Duration
	// sessionCache and tokenStore resume TLS and skip address validation
	// on reconnects; both are shared per profile and may be nil.
	sessionCache tls.ClientSessionCache
	tokenStore   quic.TokenStore
	// persona resumes the QUIC persona's handshake; per profile, its
	// caches may be nil.
	persona personaCaches
	// cacheScope files the 快速恢复连接 memory under the relay address (caches_scope.go); the caches above are
	// already scoped.
	cacheScope string
	client     cuventransport.ClientFeatures
	// cc is the tunnel congestion controller resolved for this connection
	// (DESIGN17 E7): its upload half is applied after authorization, its
	// download half is in client's NEG bits.
	cc TunnelCC
}

// https3Pending is a QUIC connection after phase 1 (handshake and the
// relay's HTTP/3 SETTINGS), before the CONNECT-UDP request.
type https3Pending struct {
	qc         *netpath.QUICConn
	client     *http3.ClientConn
	opts       https3Options
	serverName string
	port       string
	transport  *http3.Transport
	// early: the connection has 0-RTT keys and phase 2 sends the request
	// and the probe as 0-RTT data (快速恢复连接, https3_early.go).
	early bool
	// stockTLS: crypto/tls ran this handshake itself (no driver), so it carried no Mirage token; any mark came from
	// the resumed ticket (PROBE-1, dropUnmarkedTicket).
	stockTLS bool
	// resume is careful resume's state (LOSSY-5, careful_resume.go); nil when off.
	resume *carrierResume
	// flightHold: the browser flight's hold is armed on this connection (patch 55; browser_opening.go).
	flightHold bool
	// slot is the browser flight's second datagram once the flight was released (flight_slot.go); nil before, and
	// without the browser flight.
	slot *flightSlot
}

// dropUnmarkedTicket forgets the relay's crypto/tls ticket after a driverless dial the relay treated as unmarked (no
// HTTP/3 datagrams): an old, imported, rejected or no-longer-accepted ticket, or one issued on an unmarked dial,
// would otherwise keep every later dial unmarked (the token driver runs only without a ticket). The next dial then
// goes through the driver with the token. Call it after the connection is closed, so crypto/tls files no newer
// ticket from it. Without the token (off, or no relay key) it does nothing.
func (p *https3Pending) dropUnmarkedTicket() { dropUnmarkedTicket(p.opts, p.serverName, p.stockTLS) }

func dropUnmarkedTicket(opts https3Options, serverName string, stockTLS bool) {
	if !stockTLS || opts.sessionCache == nil || serverName == "" || mirageClientRandom(opts.relayKey) == nil {
		return
	}
	opts.sessionCache.Put(serverName, nil)
}

// certificateFailure reports whether a handshake failed on the relay's certificate (the pin, or chain and name
// verification): under -mirage-quic strict an unmarked hello is spliced to the decoy website, whose certificate
// fails exactly so.
func certificateFailure(err error) bool {
	if errors.Is(err, errCertificatePin) {
		return true
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	_, ok := errors.AsType[x509.CertificateInvalidError](err)
	return ok
}

// https3Carrier is an authorized CONNECT-UDP request stream.
type https3Carrier struct {
	qc   *netpath.QUICConn
	conn *quic.Conn
	// demand arms the probe ceiling while inner data crosses (outage_recover.go); nil without the ceiling.
	demand *probeDemand
	stream *http3.RequestStream
	writer *datagramLimiter
	// trmRefused: a TCP-TERM CONNECT on this carrier got an answer TCP-TERM never gives (the decoy's); the
	// carrier terminates no more TCP (tcpTerm.granted) and its flows ride WireGuard.
	trmRefused atomic.Bool
	// utmRefused: the same for a UDP-TERM request (udpterm.go): the carrier's later UDP flows ride WireGuard.
	utmRefused atomic.Bool
	features   cuventransport.RelayFeatures
	// bypass is D15-I14's per-connection policy (WP-CC, agile's): with it on
	// and tcc granted by the relay, data envelopes go out with quic-go
	// patch 15's SendDatagramBypass. Off by default; see setDatagramBypass.
	bypass atomic.Bool
	// cc is the upload controller (https3_cc.go).
	cc uplinkCC
	// resume is careful resume's state (LOSSY-5, careful_resume.go); nil when off.
	resume *carrierResume
	// trm reports whether this carrier should send with TCP-TERM's loss-tolerant controller: the relay granted trm and
	// the tunnel wants it now (标准); nil without the grant.
	trm func() bool
	// reliable: data envelopes go as capsules on the request stream (R18 reliable carriage, reliable.go).
	reliable bool
	// lossHidden: the carrier hides its loss from the inner stack (reliable carriage or ordered loss repair), so
	// the inner round trip is longer than the carrier's: the send queue's CoDel is scaled for it (writeLoop).
	lossHidden bool
	// gated: rcg was asked and granted (gated.go): the writer sends data envelopes on the request stream while the
	// upload is lossy and backlogged. No controller follows from it.
	gated bool
	// gateState is the writer's lane now, for the carrier's loss repair and flow-start copies.
	gateState cuventransport.GatedState
	// connID is UplinkCCStatus.Conn.
	connID uint64
	// srtt is the connection's smoothed RTT, which the writer gives its queue
	// (CoDel); set with the connection (the perf harness has none).
	srtt func() time.Duration
	// capsules counts envelopes sent as DATAGRAM capsules, and capsuleDrops
	// those dropped: no room in the relay's receive window, or over the unsent backlog bound
	// (TryWriteAll's ErrWouldBlock either way, which SendConnectUDPPath reports as DroppedCapsule).
	capsules, capsuleDrops atomic.Uint64
	// datagrams counts data envelopes handed to quic-go as DATAGRAMs (or
	// refused by it for another reason than size).
	datagrams atomic.Uint64

	// client and authority carry side requests on this connection (sideRequester, DESIGN19 PRIV-1).
	client    *http3.ClientConn
	authority string

	ctx      context.Context
	cancel   context.CancelFunc
	incoming chan []byte
	queue    *sendq.Queue
	// writeMu is held while the writer goroutine writes an envelope.
	writeMu sync.Mutex
	close   sync.Once
	// sealed is H1 (hotpath.go) for this carrier: data envelopes come sealed with the CONNECT-UDP prefix's room
	// in front and go to quic-go as they are. Set with the connection (the perf harness has none).
	sealed bool
	// qsid is the request stream's quarter stream ID, the CONNECT-UDP datagram prefix.
	qsid uint64
	// owned sends a sealed buffer: the connection's SendDatagramOwned (quic-go patch 31).
	owned ownedDatagramSender
	// deliver, once the manager sets it (H7), takes received datagram envelopes instead of incoming.
	deliver atomic.Pointer[func([]byte) bool]
}

// setDeliver makes the carrier a directDeliverer (H7).
func (s *https3Carrier) setDeliver(deliver func([]byte) bool) { s.deliver.Store(&deliver) }

// ownedDatagramSender is quic-go patch 31's SendDatagramOwned.
type ownedDatagramSender interface {
	SendDatagramOwned(p []byte, bypass bool) error
}

// tagSealed marks a queued data item that is a whole sealed buffer (H1): the prefix's room, then the envelope.
const tagSealed = 2

// tagStream marks a queued data envelope that rides the reliable request stream (R18 reliable carriage: a Data
// message longer than cuventransport.ReliableMinMessage on a carrier granted rc).
const tagStream = 4

var _ carrierConn = (*https3Carrier)(nil)

// https3ClientQUICConfig is the carrier's QUIC configuration before the persona and careful resume adjust it.
func https3ClientQUICConfig(opts https3Options) *quic.Config {
	c := &quic.Config{
		// The smallest Initial QUIC allows (RFC 9000 §14.1), so the first flight crosses a 1280-byte path MTU (IPv6's
		// minimum, a cellular 464XLAT path to an IPv4 relay): at quic-go's default 1280 it is 1308-1328 B on the wire
		// and such a path drops it all (TestFieldWANConnect). PMTUD grows the packets afterwards.
		InitialPacketSize:              quicInitialPacketSize,
		EnableDatagrams:                true,
		MaxIncomingStreams:             -1,
		MaxIncomingUniStreams:          8,
		InitialStreamReceiveWindow:     quicAdvertisedStreamWindow,
		MaxStreamReceiveWindow:         quicMaxStreamWindow,
		InitialConnectionReceiveWindow: quicAdvertisedConnectionWindow,
		MaxConnectionReceiveWindow:     quicMaxConnectionWindow,
		HandshakeIdleTimeout:           quicHandshakeIdle,
		MaxIdleTimeout:                 opts.idleTimeout,
		KeepAlivePeriod:                opts.keepAlive,
		TokenStore:                     opts.tokenStore,
		// quic-go patch 25: a forged Version Negotiation or Initial CONNECTION_CLOSE does not abort the dial.
		IgnoreUnauthenticatedClose: true,
		// quic-go patch 28 (SetQUICAckDecimation): acknowledge the relay's bulk downstream every 10 packets.
		AckDecimation: opts.ackDecimation,
	}
	applyProbeCeiling(c) // 断网快速恢复 (outage_recover.go), off by default
	return c
}

// dialHTTPS3 runs phase 1: the QUIC handshake and the relay's SETTINGS.
// Nothing is sent at the HTTP layer yet. With 快速恢复连接 (https3_early.go)
// and 0-RTT keys it returns at once, before the handshake.
func dialHTTPS3(ctx context.Context, opts https3Options) (*https3Pending, error) {
	host, port, _ := net.SplitHostPort(opts.authority)
	serverName := opts.serverName
	if serverName == "" {
		serverName = host
		if addr, err := netip.ParseAddr(serverName); err == nil {
			serverName = addr.WithZone("").String()
		}
	}
	tlsConfig := &tls.Config{
		ServerName:         serverName,
		RootCAs:            opts.roots,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{http3.NextProtoH3},
		ClientSessionCache: opts.sessionCache,
	}
	if len(opts.pin) != 0 {
		// The pin alone authenticates the relay, so a self-signed
		// certificate on a bare IP address works. crypto/tls still checks
		// the handshake signature against the leaf's key, and
		// VerifyConnection runs although chain and name checks are skipped,
		// on resumed connections too.
		tlsConfig.RootCAs = nil
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = verifyCertificatePin(bytes.Clone(opts.pin))
	}
	quicConfig := https3ClientQUICConfig(opts)
	// D15-I14: quic-go patch 15 is armed on every HTTP/3 carrier; it only
	// acts on datagrams sent with SendDatagramBypass, which the writer uses
	// only when setDatagramBypass is on and the relay granted tcc.
	quicConfig.DatagramCCBypass = true
	// DESIGN14 P5a wire shaping (experimental, wireshape.go) under DESIGN19 R17's full-size padding (fullpad.go).
	quicConfig.PacketSizePolicy = carrierPacketPolicy()
	// DESIGN14 P2: with the QUIC persona on, the whole persona or nothing. A
	// persona that cannot be applied fails this carrier, never falling back
	// to a stock QUIC handshake; the TCP carrier remains.
	quicConfig, _, err := chrometls.ActiveQUICConfig(quicConfig, opts.pin, chrometls.QUICOptions{
		RootCAs: opts.roots, PinError: errCertificatePin,
		SessionCache: opts.persona.utls, StageBCache: opts.persona.stageB,
		ClientRandom: mirageClientRandom(opts.relayKey), // PROBE-1 (mirage_token.go)
	})
	if err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 persona: %w", err)
	}
	// The persona's Initial size (1280 in builtin.json) would bring back the 1280-byte path MTU failure: capped at
	// 1200 as the speed test caps it (a stated persona residual: its first flight is 1200 B).
	quicConfig.InitialPacketSize = min(quicConfig.InitialPacketSize, quicInitialPacketSize)
	if n := cuventransport.SimInitialPacketSize(); n > 0 {
		quicConfig.InitialPacketSize = n // internal/sim only: its sockets give quic-go no PMTUD
	}
	applyBrowserOpening(quicConfig) // the browser-template opening (browser_opening.go), off by default
	// LOSSY-5 careful resume: start from the window last measured to this relay on this network.
	var resume *carrierResume
	if CarefulResume() {
		resume = newCarrierResume(opts.endpoint, opts.hint.Key())
		resume.idle, resume.wait = opts.innerIdle, opts.innerWait
		resume.park = opts.innerPark
		resume.configure(quicConfig)
	}
	// PROBE-1 on the stock carrier (patch 7's ClientTLSDriver and its session-storing extension,
	// chrometls/quic_stock.go): with the persona off and no ticket from this relay in crypto/tls's cache, crypto/tls's
	// own QUIC hello goes out through a driver that sets client_random to the Mirage token, and the relay's ticket from
	// that marked connection lands in the cache. Later dials run crypto/tls itself and resume from it (0-RTT with
	// 快速恢复连接); the relay counts a resumed hello whose ticket it stamped on a marked connection as marked (edge).
	// A driver dial never sends 0-RTT, so the first dial to a relay (and the one after dropUnmarkedTicket) is 1-RTT.
	if quicConfig.ClientTLSDriver == nil && !hasTicket(opts.sessionCache, serverName) {
		if random := mirageClientRandom(opts.relayKey); random != nil {
			quicConfig.ClientTLSDriver = chrometls.StockQUICDriver(chrometls.QUICOptions{
				RootCAs: opts.roots, Pin: opts.pin, PinError: errCertificatePin, ClientRandom: random,
			})
		}
	}
	// 快速恢复连接: never with a TLS driver (the persona, stage B), which
	// never gives 0-RTT keys anyway.
	var remembered *http3.Settings
	if FastResume() && quicConfig.ClientTLSDriver == nil && earlyAllowed(ctx) {
		remembered = opts.persona.early.get(earlyKey(opts, serverName))
	}
	dial := netpath.DialQUIC
	if remembered != nil {
		dial = netpath.DialQUICEarly
	}
	if opts.junk {
		early := remembered != nil
		dial = func(ctx context.Context, remote netip.AddrPort, hint netpath.Hint, t *tls.Config, c *quic.Config) (*netpath.QUICConn, error) {
			return netpath.DialQUICJunk(ctx, remote, hint, t, c, early)
		}
	}
	qc, err := dial(ctx, opts.endpoint, opts.hint, tlsConfig, quicConfig)
	if err != nil {
		if certificateFailure(err) {
			// PROBE-1: a driverless (resumed or stale-ticket) hello the relay treated as unmarked and, in Mirage
			// strict, spliced to its decoy: forget the ticket so the next dial carries the token, not the same
			// failure forever.
			dropUnmarkedTicket(opts, serverName, quicConfig.ClientTLSDriver == nil)
		}
		return nil, fmt.Errorf("Cuven HTTPS/3 TLS handshake: %w", err)
	}
	connection := qc.Conn
	transport := &http3.Transport{
		EnableDatagrams:        true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
		RememberedSettings:     remembered,
	}
	client := transport.NewClientConn(connection)
	pending := &https3Pending{qc: qc, client: client, transport: transport, opts: opts, serverName: serverName, port: port,
		stockTLS: quicConfig.ClientTLSDriver == nil, resume: resume, flightHold: quicConfig.FlightHold > 0}
	if remembered != nil && connection.ConnectionState().Offered0RTT {
		// 快速恢复连接: the request goes out with the probe in phase 2, as
		// 0-RTT data; nothing has been sent yet.
		pending.early = true
		return pending, nil
	}
	if err := pending.awaitSettings(ctx); err != nil {
		return nil, err
	}
	return pending, nil
}

// awaitSettings waits for the relay's SETTINGS, which must enable Extended
// CONNECT and HTTP datagrams. On any error the connection is closed.
func (p *https3Pending) awaitSettings(ctx context.Context) error {
	connection, client := p.qc.Conn, p.client
	select {
	case <-ctx.Done():
		p.abandon()
		return ctx.Err()
	case <-connection.Context().Done():
		p.abandon()
		return context.Cause(connection.Context())
	case <-client.ReceivedSettings():
		settings := client.Settings()
		if !settings.EnableExtendedConnect || !settings.EnableDatagrams ||
			!connection.ConnectionState().SupportsDatagrams.Remote {
			p.abandon()
			p.opts.persona.early.forget(earlyKey(p.opts, p.serverName))
			p.dropUnmarkedTicket()
			return errors.New("Cuven HTTPS/3 relay does not support CONNECT-UDP datagrams")
		}
		if FastResume() {
			p.opts.persona.early.put(earlyKey(p.opts, p.serverName), p.opts.hint.Key(), settings, connection.ConnectionStats().SmoothedRTT)
		}
	}
	return nil
}

// abandon closes a connection that lost the race.
func (p *https3Pending) abandon() {
	_ = p.qc.Close(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
}

// authorize runs phase 2: the CONNECT-UDP request with Cuven-Client and the
// relay's answer. A status other than 200 wraps ErrRelayRejected. On any
// error the connection is closed.
func (p *https3Pending) authorize(ctx context.Context) (carrierConn, *cuventransport.Codec, error) {
	return p.authorizeWithProbe(ctx, nil)
}

// authorizeWithProbe is authorize, with a Probe envelope carrying token sent
// as a capsule right behind the request headers (earlyProber).
func (p *https3Pending) authorizeWithProbe(ctx context.Context, token []byte) (carrierConn, *cuventransport.Codec, error) {
	return p.authorizeCoalesced(ctx, token, nil)
}

// carrierKind implements coalescer.
func (p *https3Pending) carrierKind() Carrier { return CarrierHTTPS3 }

// zeroRTT implements coalescer: phase 2 sends the request as 0-RTT data (快速恢复连接).
func (p *https3Pending) zeroRTT() bool { return p.early }

// authorizeCoalesced is authorizeWithProbe with the held WireGuard initiation sealed as a Data envelope in one more
// capsule behind the probe (DESIGN15 I2b, coalescer).
func (p *https3Pending) authorizeCoalesced(ctx context.Context, token, initiation []byte) (carrierConn, *cuventransport.Codec, error) {
	carrier, codec, err := p.connect(ctx, token, initiation)
	if err != nil {
		p.abandon()
		return nil, nil, err
	}
	return carrier, codec, nil
}

func (p *https3Pending) connect(ctx context.Context, probe, initiation []byte) (*https3Carrier, *cuventransport.Codec, error) {
	connection := p.qc.Conn
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	})
	defer stopCancellation()
	if p.early && initiation != nil && !EarlyInitiation() {
		// Without 0-RTT initiation the held initiation never rides 0-RTT data, and is never dropped: a caller
		// that holds one gets a 1-RTT request instead.
		p.early = false
	}
	if p.early {
		p.early = false
		carrier, codec, err := p.connectEarly(ctx, probe, initiation, stopCancellation)
		if !errors.Is(err, errEarlyRetry) {
			return carrier, codec, err
		}
		// Redo the request in 1-RTT on the same connection.
	}
	// The 1-RTT request needs the handshake's exporter (HTTPS3AuthorizationSession): a dial holding 0-RTT keys that
	// comes here (a 425, or a caller with an initiation) waits for it. A no-op for a normal dial, whose phase 1
	// already waited.
	select {
	case <-connection.HandshakeComplete():
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	stream, err := p.client.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 open request stream: %w", err)
	}
	session := cuventransport.TLSSessionFromQUIC(connection.ConnectionState())
	authorization, err := cuventransport.HTTPS3AuthorizationSession(p.opts.relayKey, session)
	if err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 session authorization: %w", err)
	}
	// The codec depends only on the TLS session and the stream, so the early
	// probe can be sealed before the response.
	codec, err := cuventransport.NewHTTPS3CodecSession(p.opts.relayKey, session, stream.StreamID())
	if err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 session key: %w", err)
	}
	return p.exchange(ctx, stream, codec, p.connectRequest(authorization), probe, initiation, false, stopCancellation)
}

// exchange sends the CONNECT-UDP request, the probe capsule and, when coalescing (DESIGN15 I2b), the WireGuard
// initiation as one more capsule, reads the relay's answer and starts the carrier. In a 0-RTT exchange (early) a
// 425 answer returns errEarlyRetry; a 0-RTT flight carries the initiation only with EarlyInitiation (planFor).
func (p *https3Pending) exchange(ctx context.Context, stream *http3.RequestStream, codec *cuventransport.Codec,
	request *http.Request, probe, initiation []byte, early bool, stopCancellation func() bool) (*https3Carrier, *cuventransport.Codec, error) {
	connection := p.qc.Conn
	codec = codec.WithSizePolicy(https3EnvelopePolicy(p.opts.policy))
	if err := stream.SendRequestHeader(request); err != nil {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 CONNECT-UDP request: %w", err)
	}
	stopped := false
	var flight []byte
	if probe != nil {
		// A capsule, never a datagram: datagrams that arrive before the relay
		// knows the stream are dropped (http3/conn.go), while the stream keeps
		// the capsule until the relay has authorized the request and reads it.
		envelope, err := codec.SealLimit(cuventransport.ClientToServer, cuventransport.Probe, probe, cuventransport.MaxDatagramSize)
		if err != nil {
			return nil, nil, fmt.Errorf("Cuven HTTPS/3 early probe: %w", err)
		}
		flight = appendTCPCapsule(envelope)
	}
	if initiation != nil {
		// DESIGN15 I2b: the WireGuard initiation in the same flight, one more capsule.
		envelope, err := codec.SealLimit(cuventransport.ClientToServer, cuventransport.Data, initiation, cuventransport.MaxDatagramSize)
		if err != nil {
			return nil, nil, fmt.Errorf("Cuven HTTPS/3 coalesced handshake: %w", err)
		}
		flight = append(flight, appendTCPCapsule(envelope)...)
	}
	if flight != nil {
		if _, err := stream.Write(flight); err != nil {
			// A relay that answers before reading the capsule (busy, a
			// conflict, or a wrong key that reached the decoy) may stop the
			// stream's send side first: its response, read below, says which.
			if se, ok := errors.AsType[*quic.StreamError](err); !ok || !se.Remote {
				return nil, nil, fmt.Errorf("Cuven HTTPS/3 early probe: %w", err)
			}
			stopped = true
		}
	}
	if !early && p.flightHold {
		// The browser flight (browser_opening.go): the request is written, so the held Finished's datagram leaves
		// with it; one Chromium GET-sized datagram follows a Chromium-like gap later. Waiting for the release costs
		// no round trip.
		select {
		case <-connection.ReleaseFlight(nil):
			// The flight's second datagram is a slot a speculative stream may take (flight_slot.go); with none
			// waiting it is the GET-sized PING as before.
			p.slot = newFlightSlot(connection)
			slot := p.slot
			crash.Go("wg/https3 sendBrowserGET", func() { sendBrowserGET(slot) })
		case <-ctx.Done():
		case <-connection.Context().Done():
			// Security review L7: a connection that dies during the hold never sends its flight, so the release
			// never comes; without this a dial context with no deadline would wait forever.
		}
	}
	var resolve func(*https3Carrier)
	if !early && !stopped && p.opts.flight != nil {
		resolve = p.opts.flight(p)
		defer func() {
			if resolve != nil {
				resolve(nil)
			}
		}()
	}
	response, err := stream.ReadResponse()
	if err != nil {
		// Only an answer is a rejection: a stream the relay ends without one
		// (a dying connection as much as a refusal) is a path failure, so
		// the race keeps trying other endpoints.
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 CONNECT-UDP response: %w", err)
	}
	if stopped && response.StatusCode == http.StatusOK {
		// An accepted request never stops the probe's capsule.
		return nil, nil, errors.New("Cuven HTTPS/3 early probe: the relay stopped the request stream")
	}
	if early && response.StatusCode == http.StatusTooEarly {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, nil, errEarlyRetry
	}
	if response.StatusCode == http.StatusServiceUnavailable {
		return nil, nil, errors.New("Cuven HTTPS/3 relay is busy")
	}
	if response.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 relay rejected CONNECT-UDP (HTTP %d): %w", response.StatusCode, ErrRelayRejected)
	}
	if strings.TrimSpace(response.Header.Get(http3.CapsuleProtocolHeader)) != cuventransport.ConnectUDPCapsuleValue {
		return nil, nil, fmt.Errorf("Cuven HTTPS/3 relay did not negotiate the capsule protocol: %w", ErrRelayRejected)
	}
	if !stopCancellation() {
		return nil, nil, ctx.Err()
	}

	liveCtx, cancel := context.WithCancel(connection.Context())
	carrier := &https3Carrier{
		qc: p.qc, conn: connection, stream: stream, connID: carrierConnSeq.Add(1),
		client: p.client, authority: net.JoinHostPort(p.serverName, p.port),
		writer:   newDatagramLimiter(stream, stream.StreamID()),
		queue:    sendq.New(quicDataQueue, quicCoverQueue),
		features: cuventransport.ParseRelayHeaders(response.Header, p.opts.client),
		ctx:      liveCtx, cancel: cancel, incoming: make(chan []byte, quicReceiveQueue),
		srtt:   func() time.Duration { return connection.ConnectionStats().SmoothedRTT },
		resume: p.resume,
		sealed: hotSealedDatagram.Load(), qsid: uint64(stream.StreamID() / 4), owned: connection,
		demand: newProbeDemand(connection, liveCtx), // 断网快速恢复's demand (outage_recover.go); nil while off
	}
	// ENVELOPE-V4: with ev4 granted, everything after the request flight (sealed above under the v3 exporter-bound
	// codec, which the relay accepts for at most those envelopes) uses the version 4 codec of this request.
	if !early {
		v4, err := sessionCodecV4(p.opts.relayKey, connection.ConnectionState(), stream.StreamID(), carrier.features)
		if err != nil {
			cancel()
			return nil, nil, fmt.Errorf("Cuven HTTPS/3 session key: %w", err)
		}
		if v4 != nil {
			codec = v4.WithSizePolicy(https3EnvelopePolicy(p.opts.policy))
		}
	}
	carrier.writer.room = connection.MaxDatagramPayload
	carrier.writer.backlog = func() int {
		stats := connection.ConnectionStats()
		return capsuleBacklog(stats.CongestionWindow, stats.SmoothedRTT)
	}
	// Only now, authorized, the stream and connection get their capsule
	// windows (quic-go patch 22): MAX_STREAM_DATA and MAX_DATA leave at once.
	// Not before the 200, which would show a decoy the raise (lead decision
	// 2). The relay is held to the advertised window for about one RTT after
	// its 200; its first downstream data answers the client's first envelopes,
	// which leave with or after the raise.
	stream.RaiseReceiveWindow(quicStreamWindow, quicConnectionWindow)
	// The upload controller (DESIGN17 E4/E7). NewReno and 断路器 change no
	// controller; BBRv3 is installed now, or as soon as the client has
	// confirmed the handshake (applyAtConnect).
	// TCP-TERM (DECISIONS #7): with trm granted in 标准, a loss-tolerant controller instead (https3_cc.go).
	if p.opts.trm != nil && carrier.features.Granted(cuventransport.NegTrm) {
		carrier.trm = p.opts.trm
	}
	carrier.gated = p.opts.gated && carrier.features.Granted(cuventransport.NegRCG) && !carrier.features.Granted(cuventransport.NegRC)
	if mode := reliableCarriage.Load(); mode == reliableForce || (mode == reliableOn && carrier.features.Granted(cuventransport.NegRC)) {
		// R18 reliable carriage (reliable.go): capsules on the request stream, under the loss-tolerant upload
		// controller (installed as TCP-TERM's is; prototype: UplinkCCStatus reports it as TCPTermination).
		carrier.reliable, carrier.lossHidden = true, true
		if carrier.trm == nil && !labReliableNewReno.Load() {
			carrier.trm = func() bool { return true }
		}
	} else if mode == reliableOrdered && carrier.features.Granted(cuventransport.NegOrd) {
		carrier.lossHidden = true
		if carrier.trm == nil {
			carrier.trm = func() bool { return true }
		}
	} else if labLossTolerantUplink.Load() {
		if carrier.trm == nil {
			carrier.trm = func() bool { return true } // the loss-tolerant upload controller alone
		}
	}
	carrier.applyAtConnect(p.opts.cc)
	carrier.resume.sample(liveCtx.Done(), connection)
	crash.Go("wg/https3:508 carrier.receiveDatagrams", func() { carrier.receiveDatagrams() })
	crash.Go("wg/https3:509 carrier.receiveCapsules", func() { carrier.receiveCapsules() })
	crash.Go("wg/https3:510 carrier.writeLoop", func() { carrier.writeLoop() })
	if resolve != nil {
		resolve(carrier)
		resolve = nil
	}
	return carrier, codec, nil
}

// newConnectUDPRequest is the CONNECT-UDP request to the relay, with the
// Cuven-Client header and authorization.
func newConnectUDPRequest(opts https3Options, serverName, port, authorization string) *http.Request {
	return &http.Request{
		Method: http.MethodConnect,
		Proto:  cuventransport.ConnectUDPProtocol,
		URL: &url.URL{
			Scheme: "https",
			Host:   net.JoinHostPort(serverName, port),
			Path:   cuventransport.ConnectUDPPathForKey(opts.relayKey),
		},
		Header: http.Header{
			http3.CapsuleProtocolHeader: []string{cuventransport.ConnectUDPCapsuleValue},
			"Authorization":             []string{authorization},
			cuventransport.ClientHeader: []string{opts.client.Header()},
			// quic-go sends "quic-go HTTP/3" unless the header is present;
			// an empty value omits it.
			"User-Agent": []string{""},
		},
	}
}

// quicInitialPacketSize is the client's QUIC Initial size: QUIC's minimum, so the handshake crosses a 1280-byte path
// MTU (IPv6's minimum; a 464XLAT path to an IPv4 relay).
const quicInitialPacketSize = 1200

func (s *https3Carrier) receiveDatagrams() {
	defer s.Close()
	for {
		data, err := s.stream.ReceiveDatagram(s.ctx)
		if err != nil {
			return
		}
		if envelope, ok := cuventransport.ParseConnectUDPDatagram(data); ok {
			if deliver := s.deliver.Load(); deliver != nil {
				if !(*deliver)(envelope) {
					return
				}
				continue
			}
			s.enqueue(envelope)
		}
	}
}

func (s *https3Carrier) receiveCapsules() {
	defer s.Close()
	parser := http3.NewCapsuleParser(cuventransport.CapsuleReader(s.stream))
	var scratch [cuventransport.MaxDatagramSize]byte
	for {
		envelope, err := cuventransport.ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil {
			return
		}
		if s.reliable {
			// Reliable carriage: a full queue holds the stream (QUIC flow control), it never drops.
			select {
			case s.incoming <- slices.Clone(envelope):
			case <-s.ctx.Done():
				return
			}
			continue
		}
		if len(s.incoming) < cap(s.incoming) {
			s.enqueue(slices.Clone(envelope))
		}
	}
}

func (s *https3Carrier) enqueue(envelope []byte) {
	select {
	case s.incoming <- envelope:
	default:
	}
}

func (s *https3Carrier) kind() Carrier { return CarrierHTTPS3 }

func (s *https3Carrier) readPacket() ([]byte, error) {
	select {
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	case packet := <-s.incoming:
		return packet, nil
	}
}

// writePacket queues envelope for the writer goroutine; a full queue drops
// it. The carrier keeps envelope.
func (s *https3Carrier) writePacket(envelope []byte) error { return s.push(envelope, false) }

// bypassEligibleWriter is a carrier that can send an envelope through the
// datagram congestion-control bypass (D15-I14) when it is on.
type bypassEligibleWriter interface {
	// writeBypassEligible is writePacket for an envelope that may use the
	// bypass: inner WireGuard data only, never a probe or a keepalive.
	writeBypassEligible(envelope []byte) error
}

func (s *https3Carrier) writeBypassEligible(envelope []byte) error { return s.push(envelope, true) }

// sealHeadroom and writeSealed make the carrier a sealedWriter (H1).
func (s *https3Carrier) sealHeadroom() int {
	if !s.sealed || s.owned == nil || s.reliable {
		return -1
	}
	return s.writer.prefix
}

func (s *https3Carrier) writeSealed(buf []byte, headroom int, eligible bool, ftag sendq.Tag) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	if headroom != s.writer.prefix || len(buf) <= headroom || len(buf)-headroom > cuventransport.MaxDatagramSize {
		return errors.New("Cuven HTTPS/3 carrier: invalid envelope size")
	}
	tag := uint8(tagSealed)
	if eligible {
		tag |= 1
	}
	s.queue.PushDataTagBits(buf, tag, ftag) // Dropped when full (a flow start only past sendq.PrioLimit).
	return nil
}

// holdWake and releaseWake make the carrier a batchWriter (H5).
func (s *https3Carrier) holdWake() bool {
	s.queue.Hold()
	return true
}

func (s *https3Carrier) releaseWake() { s.queue.Release() }

// sendSealed sends one sealed buffer (H1): the CONNECT-UDP prefix is written into its room and quic-go takes the
// buffer (patch 31). A datagram too large for the path teaches the limiter the limit and goes as a capsule, as
// SendConnectUDPPath sends it.
func (s *https3Carrier) sendSealed(buf []byte, bypass, reliable bool) {
	prefix := s.writer.prefix
	quicvarint.Append(buf[:0], s.qsid)
	buf[prefix-1] = 0 // context ID
	// reliable: a capsule whatever the size (CUVEN_R18_LOSSY_CAPSULE).
	if !reliable {
		err := s.owned.SendDatagramOwned(buf, bypass && s.bypassing())
		tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err)
		if !ok {
			s.count(cuventransport.SentDatagram, err)
			return
		}
		s.writer.learn(tooLarge)
	}
	// The capsule carries the context ID and the envelope: buf[prefix-1:], behind its own header.
	data := buf[prefix-1:]
	var header [16]byte
	h := quicvarint.Append(header[:0], 0) // DATAGRAM capsule
	h = quicvarint.Append(h, uint64(len(data)))
	capsule := make([]byte, 0, len(h)+len(data))
	capsule = append(append(capsule, h...), data...)
	if err := s.writer.TryWriteAll(capsule); errors.Is(err, quic.ErrWouldBlock) {
		s.count(cuventransport.DroppedCapsule, nil)
	} else {
		s.count(cuventransport.SentCapsule, err)
	}
}

// writeTagged is writePacket with the envelope's inner-flow tag (flow_sched.go).
func (s *https3Carrier) writeTagged(envelope []byte, eligible bool, tag sendq.Tag) error {
	return s.pushTagged(envelope, eligible, tag)
}

// setFairQueue runs the send queue in fair mode (flow_sched.go): datagrams may be reordered.
func (s *https3Carrier) setFairQueue(on bool) { s.queue.SetFair(on) }

// full reports whether a data envelope would be dropped now (carrierManager skips sealing it, SkipSealWhenFull).
func (s *https3Carrier) full() bool { return s.queue.DataFull() }

// SkipSealWhenFull (Solomon push, on by default): the client does not seal a Data envelope that its HTTPS/3 send
// queue would drop, so a flood beyond the path costs no AEAD work.
var SkipSealWhenFull = true

func (s *https3Carrier) push(envelope []byte, eligible bool) error {
	return s.pushTagged(envelope, eligible, sendq.Tag{})
}

func (s *https3Carrier) pushTagged(envelope []byte, eligible bool, tag sendq.Tag) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	if len(envelope) == 0 || len(envelope) > cuventransport.MaxDatagramSize {
		return errors.New("Cuven HTTPS/3 carrier: invalid envelope size")
	}
	s.queue.PushDataTagged(envelope, eligible, tag) // Dropped when full (a flow start only past sendq.PrioLimit).
	return nil
}

// writeCover queues envelope behind any data; it reports false when the
// cover queue is full. The carrier keeps envelope.
func (s *https3Carrier) writeCover(envelope []byte) bool { return s.writeCoverAs(envelope, 0) }

// writeCoverAs is writeCover for an envelope sized as a Data message of asData bytes: the writer sends it the way it
// sends such a data envelope (P6, cuventransport/reliable_carriage.go).
func (s *https3Carrier) writeCoverAs(envelope []byte, asData int) bool {
	if s.ctx.Err() != nil || len(envelope) == 0 || len(envelope) > cuventransport.MaxDatagramSize {
		return false
	}
	return s.queue.PushCoverTag(envelope, cuventransport.CoverTag(asData))
}

// writeLoop hands the queued envelopes to quic-go, data first, until the
// carrier closes. Writes go through this goroutine because SendDatagram
// blocks once quic-go has 32 datagrams queued, until its congestion
// controller sends one, which on a dead path does not happen before the
// connection closes. Meanwhile the queue drops new envelopes, so the tunnel
// keeps running: after a swap its packets go to the new carrier at once,
// not stale and seconds late.
func (s *https3Carrier) writeLoop() {
	var datagram [1 + cuventransport.MaxDatagramSize]byte
	var rttUpdated time.Time
	var popped uint64
	var capsule []byte
	lossy := cuventransport.NewLossyMeter() // CUVEN_R18_LOSSY_CAPSULE; nil: off
	var lossStats func() (uint64, uint64)
	if lossy != nil {
		lossStats = cuventransport.ConnLossStats(s.conn)
	}
	var gate *cuventransport.GatedMeter // rcg (gated.go); nil: not granted
	var gateStats func() cuventransport.GatedStats
	if s.gated && !s.reliable {
		gate, gateStats = cuventransport.NewGatedMeter(), cuventransport.ConnGatedStats(s.conn)
	}
	gatedNow := false // the lane of the envelope before this one
	for {
		envelope, cover, tag, ok := s.queue.PopTag(s.ctx.Done())
		if !ok {
			return
		}
		eligible := tag&1 != 0
		if gate != nil {
			// The sender's own state (internal/gatemeter): on the stream lane its unsent bytes, on the DATAGRAM lane
			// a send queue that is not empty although the writer just took from it.
			busy := s.queue.DataQueued() > 0
			if gatedNow {
				busy = s.stream.UnsentBytes() >= cuventransport.GatedStreamBusy
			}
			now := time.Now()
			gate.Busy(now, busy)
			gatedNow = gate.Reliable(now, gateStats)
			s.gateState.Set(gatedNow, gate.Loss())
		}
		// H8 (hotpath.go): the clock is read for this check on one envelope in rttCheckEvery, not on each.
		if popped++; (popped%rttCheckEvery == 1 || !hotFewerClocks.Load()) && time.Since(rttUpdated) >= sendq.RTTUpdate {
			rttUpdated = time.Now()
			rtt := s.srtt()
			if s.lossHidden {
				rtt *= time.Duration(cuventransport.ReliableAQMScale()) // the inner round trip behind loss recovery
			}
			s.queue.SetRTT(rtt)
		}
		reliable := (!cover || cuventransport.CoverFollowsData() && (tag&tagStream == 0 || !s.reliable)) &&
			(gatedNow || lossy.ReliableFor(len(envelope), time.Now(), lossStats)) // gatedNow: rcg, every envelope
		s.writeMu.Lock()
		switch {
		case tag&tagSealed != 0:
			s.sendSealed(envelope, eligible, reliable)
		case cover && (reliable || tag&tagStream != 0 && s.reliable):
			// P6 (cuventransport/reliable_carriage.go): cover a data envelope of its size would ride the stream as
			// rides it too; without room it is dropped, never sent another way.
			cuventransport.SendCoverCapsule(s.stream, envelope, s.reliableBacklog(), &capsule)
		case cover:
			// One QUIC DATAGRAM and never the capsule fallback; an envelope
			// that does not fit teaches the limiter the limit and is
			// dropped.
			_ = s.writer.SendDatagram(datagram[:1+copy(datagram[1:], envelope)])
		case tag&tagStream != 0:
			// R18 reliable carriage (reliable.go), ahead of the lossy capsule: the envelope goes as a capsule on the request stream.
			if cuventransport.SendReliable(s.stream, envelope, s.reliableBacklog, s.ctx.Done(), &capsule) {
				s.capsules.Add(1)
			}
		case reliable:
			s.count(cuventransport.SendConnectUDPCapsule(s.writer, envelope))
		case eligible && s.bypassing():
			// Only envelopes the carrier manager marked eligible: Data
			// carrying a WireGuard transport message with content (type 4,
			// more than 32 bytes). Keepalives, handshakes, probes, cover,
			// capsules and stream frames stay under the congestion window.
			s.count(cuventransport.SendConnectUDPPath(bypassWriter{s.writer}, envelope))
		default:
			s.count(cuventransport.SendConnectUDPPath(s.writer, envelope))
		}
		s.writeMu.Unlock()
		s.queue.Written()
	}
}

func (s *https3Carrier) count(path cuventransport.SendPath, _ error) {
	switch path {
	case cuventransport.SentDatagram:
		s.datagrams.Add(1)
	case cuventransport.SentCapsule:
		s.capsules.Add(1)
	case cuventransport.DroppedCapsule:
		s.capsuleDrops.Add(1)
	}
}

// setDatagramBypass turns D15-I14's datagram congestion-control bypass on or
// off for this connection. It takes effect only where the relay granted tcc
// (Cuven-Relay-X, WP-NEG). Never on by default: the user's 实验性 choice
// 「断路器」 (Config.TunnelCC, or SetUplinkCC) turns it on, through
// applyUplinkCC.
func (s *https3Carrier) setDatagramBypass(on bool) { s.bypass.Store(on) }

// granter is WP-NEG's RelayFeatures.Granted (wire's branch). Until it lands
// RelayFeatures does not implement it and the bypass stays inert.
type granter interface {
	Granted(cuventransport.NegBit) bool
}

// bypassing reports whether data envelopes use the bypass now.
func (s *https3Carrier) bypassing() bool {
	if !s.bypass.Load() {
		return false
	}
	g, ok := any(s.features).(granter)
	return ok && g.Granted(cuventransport.NegTCC)
}

// bypassWriter is the carrier's datagram writer that sends through quic-go
// patch 15's SendDatagramBypass, with the same learned limit.
type bypassWriter struct{ *datagramLimiter }

func (w bypassWriter) SendDatagram(data []byte) error { return w.send(data, true) }

// maxDatagramPayload is the largest envelope one DATAGRAM can carry now: the
// connection's limit (quic-go patch 20, D17-E2) less the quarter stream ID
// and context ID, for A5's segment fitting and the capsule decision; 0 when
// the relay does not accept datagrams.
func (s *https3Carrier) maxDatagramPayload() int {
	return max(0, s.conn.MaxDatagramPayload()-s.writer.prefix)
}

func (s *https3Carrier) maxEnvelope() int {
	return s.writer.maxEnvelope(time.Now())
}

func (s *https3Carrier) stats() carrierStats {
	stats := s.conn.ConnectionStats()
	return carrierStats{
		srtt: stats.SmoothedRTT, rttvar: stats.MeanDeviation, minRTT: stats.MinRTT,
		packetsSent: stats.PacketsSent, packetsLost: stats.PacketsLost,
		packetsReceived: stats.PacketsReceived, packetsMissing: stats.PacketsMissing,
		bytesSent: stats.BytesSent, bytesReceived: stats.BytesReceived,
		queued:      s.queue.Waiting(),
		keyExchange: s.conn.ConnectionState().TLS.CurveID,
		capsules:    s.capsules.Load(), capsuleDrops: s.capsuleDrops.Load(), datagrams: s.datagrams.Load(),
	}
}

func (s *https3Carrier) packetsReceived() uint64 {
	return s.conn.ConnectionStats().PacketsReceived
}

func (s *https3Carrier) relayFeatures() cuventransport.RelayFeatures { return s.features }

func (s *https3Carrier) migrate(ctx context.Context, hint netpath.Hint) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	// LOSSY-5: the migration resumes with what was remembered for the network it moves to (careful_resume.go).
	prev := s.resume.setNetwork(hint.Key())
	err := s.qc.Migrate(ctx, hint)
	if err != nil && s.resume != nil {
		s.resume.setNetwork(prev)
	}
	return err
}

func (s *https3Carrier) setWriteErrorHandler(f func()) { s.qc.OnWriteError(f) }

func (s *https3Carrier) done() <-chan struct{} { return s.ctx.Done() }

func (s *https3Carrier) Close() error {
	s.close.Do(func() {
		s.cancel()
		_ = s.qc.Close(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	})
	return nil
}

// verifyCertificatePin returns a VerifyConnection callback that accepts only
// a leaf certificate whose SHA-256 digest of the DER encoding equals pin. The
// error names neither digest.
func verifyCertificatePin(pin []byte) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errCertificatePin
		}
		digest := sha256.Sum256(state.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
			return errCertificatePin
		}
		return nil
	}
}

// datagramLimiter knows the largest envelope the QUIC connection accepts as a
// datagram now, so padding does not push envelopes onto the capsule fallback.
// Writes are serialized by the caller; maxEnvelope may run concurrently.
type datagramLimiter struct {
	stream cuventransport.DatagramWriter
	// prefix is the quarter stream ID and context ID that precede each
	// envelope in a QUIC DATAGRAM frame.
	prefix int
	// room is the connection's current datagram payload limit (quic-go patch
	// 20's MaxDatagramPayload, 0 when the relay accepts no datagrams), so
	// sizing starts from the limit before any refusal (hs throughput spec B).
	// Without it (tests) the limit is learned from refusals.
	room func() int
	// backlog bounds the capsule data waiting unsent in the stream (see
	// capsuleBacklog); nil (tests) does not bound it.
	backlog func() int
	limit   atomic.Pointer[learnedLimit]
}

// The capsule backlog bound (hs throughput spec A, lead decision 3): a larger
// window must remove only the slow-start burst drops, not trade drops for a
// standing queue. A capsule that would leave more than max(64 KiB, 50 ms at
// the connection's rate) unsent in the request stream is dropped and counted,
// as a full window drops it. Only data never sent counts (UnsentBytes, lead
// decision (i)): lost data waiting for retransmission does not, so a loss burst
// does not become a drop burst (counted, it dropped 600–950 capsules after the
// outer loss in a PMTUD-phase slow start and the tunnel's TCP collapsed).
const (
	minCapsuleBacklog   = 64 << 10
	capsuleBacklogDelay = 50 * time.Millisecond
)

// capsuleBacklog is the bound for a connection whose congestion window is cwnd
// bytes at smoothed RTT srtt: its rate (cwnd per srtt) for
// capsuleBacklogDelay, at least minCapsuleBacklog.
func capsuleBacklog(cwnd uint64, srtt time.Duration) int {
	if srtt <= 0 {
		return minCapsuleBacklog
	}
	return max(minCapsuleBacklog, int(min(float64(cwnd)*float64(capsuleBacklogDelay)/float64(srtt), 1<<30)))
}

type learnedLimit struct {
	envelope int
	expires  time.Time
}

func newDatagramLimiter(stream cuventransport.DatagramWriter, id quic.StreamID) *datagramLimiter {
	return &datagramLimiter{stream: stream, prefix: quicvarint.Len(uint64(id/4)) + 1}
}

func (w *datagramLimiter) maxEnvelope(now time.Time) int {
	if w.room != nil {
		if room := w.room(); room > 0 {
			return min(max(1, room-w.prefix), cuventransport.MaxDatagramSize)
		}
	}
	if limit := w.limit.Load(); limit != nil && now.Before(limit.expires) {
		return limit.envelope
	}
	return cuventransport.MaxDatagramSize
}

func (w *datagramLimiter) SendDatagram(data []byte) error { return w.send(data, false) }

// send sends one DATAGRAM, through SendDatagramBypass when bypass is set and
// the stream has it (quic-go patch 15), and learns the limit from a refusal.
func (w *datagramLimiter) send(data []byte, bypass bool) error {
	var err error
	if b, ok := w.stream.(interface{ SendDatagramBypass([]byte) error }); bypass && ok {
		err = b.SendDatagramBypass(data)
	} else {
		err = w.stream.SendDatagram(data)
	}
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		w.learn(tooLarge)
	}
	return err
}

// learn records the limit a refusal names.
func (w *datagramLimiter) learn(tooLarge *quic.DatagramTooLargeError) {
	envelope := min(max(1, int(tooLarge.MaxDatagramPayloadSize)-w.prefix), cuventransport.MaxDatagramSize)
	w.limit.Store(&learnedLimit{envelope: envelope, expires: time.Now().Add(datagramLimitLifetime)})
}

// TryWriteAll queues a capsule unless the stream's flow control has no room
// or the unsent backlog would pass its bound; either way it returns
// quic.ErrWouldBlock, which SendConnectUDPPath reports as a dropped capsule.
func (w *datagramLimiter) TryWriteAll(data []byte) error {
	if w.backlog != nil {
		if s, ok := w.stream.(interface{ UnsentBytes() int }); ok && s.UnsentBytes()+len(data) > w.backlog() {
			return quic.ErrWouldBlock
		}
	}
	return w.stream.TryWriteAll(data)
}

// sideSession, sideAuthorization and sideRoundTrip make the carrier a sideRequester (DESIGN19 PRIV-1): one more
// HTTP/3 request on the carrier's QUIC connection, beside the CONNECT-UDP stream.
func (c *https3Carrier) sideSession() cuventransport.TLSSession {
	return cuventransport.TLSSessionFromQUIC(c.conn.ConnectionState())
}

func (c *https3Carrier) sideAuthorization(relayKey []byte) (string, error) {
	return cuventransport.HTTPS3AuthorizationSession(relayKey, c.sideSession())
}

func (c *https3Carrier) sideRoundTrip(ctx context.Context, path, authorization string, body []byte, limit int) (int, []byte, error) {
	request := (&http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: c.authority, Path: path},
		Host:   c.authority,
		Header: http.Header{
			"Authorization": {authorization},
			"Content-Type":  {"application/octet-stream"},
			"User-Agent":    {""},
		},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}).WithContext(ctx)
	response, err := c.client.RoundTrip(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, answer, nil
}

// hasTicket reports whether cache holds a session for key (crypto/tls's cache key: the ServerName).
func hasTicket(cache tls.ClientSessionCache, key string) bool {
	if cache == nil || key == "" {
		return false
	}
	cs, ok := cache.Get(key)
	return ok && cs != nil
}

// readsOwned makes the carrier an ownedReader (H3): a datagram is quic-go's own copy of the frame, and a capsule
// is cloned out of the parser's scratch.
func (s *https3Carrier) readsOwned() bool { return true }
