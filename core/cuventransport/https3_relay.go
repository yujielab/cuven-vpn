package cuventransport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"

	"github.com/yujielab/cuven-vpn/core/shaping/profile"
)

const (
	// https3RequestTimeout is how long an authorized session may wait for
	// its first WireGuard frame.
	https3RequestTimeout = 5 * time.Second
	// https3HandshakeIdleTimeout bounds how long a stalled handshake holds a
	// connection slot. quic-go allows twice as long for a whole handshake.
	https3HandshakeIdleTimeout = 5 * time.Second
	// https3IdleTimeout is the shortest QUIC idle timeout.
	https3IdleTimeout = 15 * time.Second
	// h3DataQueue and h3CoverQueue bound the envelopes waiting for a
	// session's writer goroutine; CoDel keeps the data queue from standing.
	h3DataQueue  = 1024
	h3CoverQueue = 4
	// defaultPreAuthMaxAge closes a connection that is still unauthorized
	// this long (±10 %) after HTTP/3 starts serving it, only as a backstop:
	// the HTTP idle timeout closes idle visitors much earlier.
	defaultPreAuthMaxAge = time.Hour
	// defaultHTTPIdleTimeout matches the TCP decoy's keep-alive.
	defaultHTTPIdleTimeout = 60 * time.Second
	// preAuthBudget is the number of QUIC connections admitted beyond
	// MaxPeers, for clients that have not yet sent an authorized
	// CONNECT-UDP request and for visitors of the decoy site.
	preAuthBudget = 32
	// prefixConnectionFactor sets the limit on unauthorized connections per
	// IPv4 /24 or IPv6 /48 as a multiple of the per-IP limit.
	prefixConnectionFactor = 4
	// datagramLimitLifetime is how long a learned QUIC datagram limit is
	// kept before full-size envelopes are tried again, since path MTU
	// discovery can raise the limit.
	datagramLimitLifetime = 30 * time.Second
	// migrationCheckInterval is how often a session checks, on received
	// traffic, whether its client moved to another address.
	migrationCheckInterval = time.Second
	// https3InitialConnectionWindow and https3ConnectionWindow are the
	// initial and largest QUIC receive window of a connection, and so bound
	// what its streams hold together: a connection that carries an
	// authorized speed test upload may grow to speedReceiveWindow instead
	// (allowWindowIncrease). Stream windows start at 64 KiB and grow to
	// https3StreamWindow, or to speedReceiveWindow on such a connection
	// (allowStreamWindowIncrease).
	https3InitialConnectionWindow = 128 << 10
	https3ConnectionWindow        = 512 << 10
	https3StreamWindow            = 256 << 10
	// carrierStreamWindow and carrierConnectionWindow are how far the receive windows of a connection that carries
	// an authorized CONNECT-UDP session may grow (upstream capsules: an envelope too large for a DATAGRAM rides the
	// stream, and a slow-start burst during PMTUD must not run out of credit). They match the client's own
	// maximum windows (wg/https3.go, 4 MiB and 5 MiB). Every other connection keeps the bounds above, and the
	// initial values in the transport parameters stay today's (the unauthenticated bound, TestServerPersona).
	// What carrier (and speed test) connections grow past https3ConnectionWindow comes out of one window budget
	// for the relay (carrierWindowBudget), so the worst case (every session's window full and unread) is the budget plus
	// today's https3ConnectionWindow per connection, not 512 × 5 MiB = 2.5 GiB at -max-peers 512.
	carrierStreamWindow = 4 << 20
	// carrierRaiseStream and carrierRaiseConnection are the windows an authorized CONNECT-UDP stream and its
	// connection are raised to at authorization, before the 200 (RaiseReceiveWindow, quic-go patch 22): MAX_STREAM_DATA
	// and MAX_DATA go out at once, inside 1-RTT packets, so a capsule burst in the session's first RTTs has credit
	// without a larger initial value in the transport parameters. Auto-tuning may then grow them to the carrier
	// bounds.
	carrierRaiseStream     = 2 << 20
	carrierRaiseConnection = 5 << 19
	// carrierWindowBudgetMax caps the window budget (carrierWindowBudget, hostmem.go).
	carrierWindowBudgetMax  = 256 << 20
	carrierConnectionWindow = 5 << 20
)

var errHTTPS3Busy = errors.New("HTTPS/3 connection limit reached")

// errStalledHandshake is the cause an unfinished handshake closed as stalled is cancelled with.
var errStalledHandshake = errors.New("cuventransport: a stalled handshake closed for a newcomer")

// preAuthEvictAfter is how long HTTP/3 serves an unauthorized connection, or
// the TCP port holds a connection without an authorized carrier stream,
// before a newcomer may take its slot at a limit. Tests change it.
var preAuthEvictAfter = time.Second

// stalledHandshakeAfter is how long an unfinished handshake runs before a validated newcomer may close it
// (closeStalledLocked): max(3 s, half the handshake idle timeout), since a live handshake on a satellite or
// congested mobile path, with a Retry or a retransmitted first flight, can take 1.5–3 s (the lead's decision).
var stalledHandshakeAfter = max(3*time.Second, https3HandshakeIdleTimeout/2)

// HTTPS3Options configures the HTTPS relay (HTTP/3 and the TCP carrier) and
// the decoy website it shows to every request that is not an authorized
// carrier request.
type HTTPS3Options struct {
	// DecoyURL is an http or https origin that receives decoy requests
	// through a reverse proxy. Client addresses are not forwarded.
	DecoyURL string
	// DecoyDir is a directory of static files served when DecoyURL is
	// empty. Directories are never listed and dot files are hidden. With
	// neither option every decoy request gets the persona's empty 404 (the
	// reference file server over an empty site, E1), or with NoServerPersona
	// the stock Go server's 404 (http.NotFound).
	DecoyDir string
	// DecoySite, when DecoyURL and DecoyDir are empty, is a website generated
	// from the install's seed (DESIGN19 PROBE-2, decoy_site.go), served by the
	// persona's file server with its own 404 page.
	DecoySite *GeneratedSite
	// ServerHeader, when set, is the Server header of every static or default
	// decoy answer on all three HTTP versions (DESIGN19 PROBE-2; off by default:
	// a server name invites checks of the stack values it implies).
	ServerHeader string
	// Counters, when set, receives the operator counters (counters.go, DESIGN19 PROBE-E).
	Counters *RelayCounters
	// MaxConnectionsPerIP limits the unauthorized QUIC connections of one
	// IPv4 address or IPv6 /64 (PROBE-D: authorized carriers are not limited
	// per address, so devices behind one carrier-grade NAT address are bound
	// only by the totals and the per-key session cap). It is at most just under
	// a quarter of the unauthorized room (32 + min(64, MaxPeers/8)), so one
	// address's connections and as many handshakes in flight stay below the
	// global Retry threshold (half the room) while the relay has room for
	// carriers, and never reach the room shared by all; zero selects that
	// bound. Over it, a validated
	// newcomer takes the place of the address's own oldest idle unauthorized
	// connection; as many handshakes that have not validated their address
	// yet may be in flight. Unauthorized connections are also limited to four
	// times this value per IPv4 /24 or IPv6 /48.
	MaxConnectionsPerIP int
	// PreAuthMaxAge closes a connection that is still unauthorized this long (±10 %) after
	// HTTP/3 starts serving it. Zero selects one hour. (Replaces PreAuthTimeout.)
	PreAuthMaxAge time.Duration
	// IdleTimeout is the HTTP/3 idle timeout: a connection with no open request stream for
	// this long is closed with H3_NO_ERROR. Zero selects 60 s.
	IdleTimeout time.Duration
	// DisableTCPCarrier serves only the decoy on the TCP listener.
	DisableTCPCarrier bool
	// MaxCoverLevel is the highest cover level granted, 0..2. Zero grants none.
	MaxCoverLevel int
	// ProbeCeiling (断网快速恢复, quic-go patch 37; outage_recover.go) is the probe ceiling of the connections that
	// carry an authorized Cuven Solomon session; zero (the default) keeps quic-go's backoff.
	ProbeCeiling time.Duration
	// CoverPauseSilent (outage_recover.go) skips a Solomon session's downstream cover while nothing has arrived from
	// the client for max(3·SRTT, 500 ms), so an outage does not fill the congestion window with cover.
	CoverPauseSilent bool
	// ProbeSplit (quic-go patch 46, outage_recover.go) gives every connection of the listener split probe pairs:
	// one probe per PTO, never ahead of upstream's two per doubling PTO, the gaps between them probed. ProbeCeiling,
	// if set, wins for the connections it arms.
	ProbeSplit bool
	// ProbeOnHeard (quic-go patch 58, outage_recover.go) arms the reactive probe on the connections that carry an
	// authorized Cuven Solomon session: the first 1-RTT packet heard from the client while PTOs run is answered
	// with one probe at once. The PTO timer is quic-go's, so a silent client is probed exactly as before.
	ProbeOnHeard bool
	// BBRCongestionControl sends with BBR (the local quic-go's port of
	// Hysteria 2's BBRv1) instead of NewReno. Experimental: in the BENCH7
	// harness it cut the queueing delay under random loss (200 ms, 1 %: p99
	// 343 -> 105 ms) but slowed clean and rate-limited paths, because its
	// pacing holds back the inner TCP's ramp-up. It changes nothing on the
	// wire.
	BBRCongestionControl bool
	// NoFullPad turns off DESIGN19 R17's downstream full-size padding (fullpad.go): by default the relay pads each
	// ack-eliciting 1-RTT packet within FullPadReach of the path's maximum up to it, as real H3 servers fill bulk
	// packets. cuven-wg-relay -fullpad=false sets it.
	NoFullPad bool
	// AckDecimation acknowledges the client's upstream as Chromium does once it carries bulk data (quic-go patch
	// 28): every 10 ack-eliciting packets or a quarter of the minimum RTT instead of every 2; gaps and ECN-CE are
	// still acknowledged at once. It saves the client receiving ACKs and the relay sending them; nothing else on
	// the wire changes. cuven-wg-relay -quic-ack-decimation sets it.
	AckDecimation bool
	// CoverBytesPerSecond bounds all downstream cover together. Zero selects 4,000,000.
	CoverBytesPerSecond int
	// Routes, if set, is offered every request that is not an authorized carrier request,
	// before the decoy. Over TCP only TLS 1.3 connections reach it.
	Routes RouteHandler
	// SpeedTest serves the speed test routes of every relay key (speed.go, SpeedPathForKey)
	// on HTTP/3 and, with the TCP carrier, on the TCP port, and announces them with speed=1
	// in RelayHeader. Without it those requests get the decoy, as before the routes, and the
	// relay's headers are unchanged. With it, only a connection that carries an authorized
	// speed test upload may grow its QUIC receive windows past those of a relay without the
	// option; every other connection, an unauthenticated one included, sees the same windows.
	SpeedTest bool
	// EarlyData accepts 0-RTT on the HTTPS/3 port for 快速恢复连接 (DESIGN19 REL-1b, 实验性; early_relay.go): a
	// CONNECT-UDP request in a client's 0-RTT data starts its session one round trip earlier. Off: 0-RTT stays off.
	EarlyData bool
	// EarlyInitiation (with EarlyData; REL-1b): an early session forwards one WireGuard handshake initiation that
	// follows the probe before the QUIC handshake completes, so WireGuard answers with the handshake (earlyGate).
	EarlyInitiation bool
	// EarlyWindow (with EarlyData; REL-1b) is how old a ticket may be and still carry early data. At most 10
	// minutes (or 0): the original rules. Longer: requests must carry clock-stamped nonces (early_relay.go), so the
	// nonce cache stays minutes long and 0-RTT keeps working after a long idle.
	EarlyWindow time.Duration
	// NoServerPersona keeps the stack values of relays before D14-P4b (persona.go): Alt-Svc ma=86400, the TCP
	// port's TLS versions and suites of the given configuration (TLS 1.3 only with a pinned certificate, TLS 1.2 with
	// Go's default suites under -acme-domain), Go's default groups, net/http's file server for the static decoy and a
	// QUIC idle timeout of max(15 s, IdleTimeout).
	NoServerPersona bool
	// Mirage selects D14-P3's mode on the TCP port (mirage_relay.go; EXP, an operator opt-in). The QUIC port has its
	// own mode, MirageQUIC.
	Mirage MirageMode
	// DatagramMark (DESIGN19, 实验性; off by default until clients send the mark): the QUIC port offers DATAGRAM
	// frames only to a connection whose ClientHello carries a valid, first-seen Mirage token in client_random (the
	// PROBE-A one-shot cache); every other connection, a prober's included, gets transport parameters without
	// max_datagram_frame_size, as the persona's reference server sends. A client without the mark cannot use the QUIC
	// carrier and falls back to TCP.
	DatagramMark bool
	// datagramMark is DatagramMark's router (newHTTPSRelay).
	datagramMark *mirageRouter
	// datagramTickets stamps the session tickets of marked connections, so a token-less 0-RTT resumption of one is
	// marked too (newHTTPSRelay; bound in serve). Nil: only a token marks.
	datagramTickets *markTickets
	// Twin serves D14-P3 shape T (Origin Twin, twin.go; 实验性) on a second address; nil: none.
	Twin *TwinOptions
	// MirageOrigin is DESIGN19 PROBE-1's Mirage 直通 (实验性, an operator opt-in, off by default; D-20): with Mirage
	// strict, the TCP port's connections without a valid token (replays included) are spliced to the operator's
	// own origin web server instead of the decoy-only server, exactly as shape T splices (twin.go, origin_dial.go;
	// the same bounds, PROXY header and private-origin rule), but on the relay's primary address. It needs a domain
	// relay whose origin serves the relay's very certificate chain (the same ACME certificate files): the start
	// check verifies the origin's chain for Domain (WebPKI, or Roots) and the splice runs only while that chain is
	// byte for byte the relay's own, checked at start and every twinCompareEvery; otherwise those connections get
	// the decoy-only server, as without the option. Its Listener stays nil (the relay's TCP listener serves). nil:
	// none. TCP only: the QUIC port is not covered.
	MirageOrigin *TwinOptions
	// MirageQUIC is PROBE-1's Mirage on the HTTPS/3 (QUIC) port (mirage_quic.go, 实验性): MirageCompat opens each
	// new client's Initial packets and counts its token; MirageStrict also sends every client without a valid token,
	// datagram for datagram, to MirageQUICOrigin's UDP port while that origin answers (and MirageOrigin, when set, is
	// active). MirageOff: the socket is handed to quic-go untouched.
	MirageQUIC MirageMode
	// MirageQUICOrigin is the origin's UDP host:port for MirageQUIC strict.
	MirageQUICOrigin string
	// H2liteRelay serves HTTP/2 on the TCP port with h2lite instead of net/http's server (D14-P5b relay, 实验性):
	// the reference server's SETTINGS (1 MiB windows) for everyone, raised to relayCarrierWindow for an authorized
	// carrier only (announce, then raise).
	H2liteRelay bool
	// FirstFlightPadding adds a random-length Cuven-Relay-P header to carrier responses (D14-P5c, 实验性).
	FirstFlightPadding bool
	// BrowserAnswer shapes the relay's answer to a CONNECT-UDP request like the decoy's answer to a browser's GET
	// (browser_answer.go, 实验性, off by default): one flight of 2 datagrams. It needs quic-go patch 55.
	BrowserAnswer bool
	// MirageReport, when set, receives Mirage's coverage each time another relay key is first seen with a token.
	MirageReport func(MirageCoverage)
	// Rome serves Cuven Rome (ROME-v1) on both ports, between the Solomon carrier and the website; nil: none. With
	// it the relay allows the persona reference's stream limits (QUIC 100/100, HTTP/2 250), and a Rome-authorized
	// QUIC connection may grow its receive windows to romeStreamWindow and romeConnectionWindow.
	Rome *RomeServer
}

// applyHTTPSDefaults fills in and checks opts.
func applyHTTPSDefaults(opts *HTTPS3Options, cfg RelayConfig) error {
	if opts.PreAuthMaxAge == 0 {
		opts.PreAuthMaxAge = defaultPreAuthMaxAge
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = defaultHTTPIdleTimeout
	}
	if opts.CoverBytesPerSecond == 0 {
		opts.CoverBytesPerSecond = defaultCoverBytesPerSecond
	}
	if opts.PreAuthMaxAge < 0 || opts.IdleTimeout < 0 || opts.MaxConnectionsPerIP < 0 || opts.CoverBytesPerSecond < 0 {
		return errors.New("HTTPS relay timeouts and limits must not be negative")
	}
	if opts.MaxCoverLevel < 0 || opts.MaxCoverLevel > MaxCoverLevel {
		return errors.New("HTTPS relay cover level must be between 0 and 2")
	}
	return nil
}

// ServeHTTPS3Relay owns conn and runs a fixed-target HTTP/3 CONNECT-UDP
// service carrying version 3 envelopes, without a TCP listener: it is
// ServeHTTPSRelay with a nil TCP listener.
func ServeHTTPS3Relay(ctx context.Context, conn *net.UDPConn, tlsConfig *tls.Config, cfg RelayConfig, opts HTTPS3Options) error {
	return ServeHTTPSRelay(ctx, conn, nil, tlsConfig, nil, cfg, opts)
}

// serveHTTP3 serves HTTP/3 on conn: CONNECT-UDP for the hub's keys, then the
// hub's speed test routes, then opts.Routes, then the decoy for every other
// request. Each key has its own request paths from ConnectUDPPathForKey and
// SpeedPathForKey.
//
// At most MaxPeers authorized connections and 32 further connections are
// admitted, and at most 32 + min(64, MaxPeers/8) unauthorized ones. A
// connection with no open request stream for the HTTP idle timeout is closed,
// and an unauthorized one at the latest after PreAuthMaxAge, so
// unauthenticated clients cannot hold slots forever. When a validated
// connection finds its per-IP, per-network, total or unauthorized limit
// reached, it takes the slot of an unauthorized connection in the way that no
// relay endpoint holds (HoldConnection) and that HTTP/3 has served for at
// least a second, or of any age when it is the address's own (PROBE-D), the
// oldest one with no request in progress if there is one, so clients that
// reconnect quickly cannot keep others out. Only unauthorized connections are
// limited per address. QUIC Retry validates client addresses once
// unauthorized connections fill half their room (global load only; one
// address's share is a quarter), so spoofed handshakes cannot exhaust the
// budget, and they never displace another connection.
func serveHTTP3(ctx context.Context, conn net.PacketConn, tlsConfig *tls.Config, cfg RelayConfig, opts HTTPS3Options,
	hub *relayHub, decoy http.Handler, admission *https3Admission) error {
	relay := &https3Relay{hub: hub, routes: opts.Routes, decoy: decoy, rome: opts.Rome, probeCeiling: opts.ProbeCeiling > 0,
		coverPauseSilent: opts.CoverPauseSilent, probeOnHeard: opts.ProbeOnHeard}
	if opts.BrowserAnswer || BrowserAnswerAll.Load() {
		relay.answer = newBrowserAnswer(decoy, opts.DecoyURL == "")
	}
	transport := &quic.Transport{
		Conn:                conn,
		VerifySourceAddress: admission.requireRetry,
		ConnContext:         admission.connContext,
	}
	defer transport.Close()
	quicTLS := tlsConfig.Clone()
	quicTLS.MinVersion = tls.VersionTLS13
	if !opts.NoServerPersona {
		personaTLS(quicTLS, false)
	}
	// ListenEarly: the relay's HTTP/3 SETTINGS go out with its first flight
	// (0.5-RTT), so a client can send its request one round trip earlier.
	// 0-RTT stays off (Allow0RTT is false) unless EarlyData (REL-1b,
	// early_relay.go) or Rome accepts early ticket logins (-rome-0rtt). A
	// connection's slot is only promoted once the handshake has validated its
	// address (serve) or an early request passed, and with 0-RTT accepted every
	// request but CONNECT-UDP and Rome's waits for the handshake (awaitHandshake).
	quicConfig := https3QUICConfig(cfg, opts)
	if opts.EarlyData {
		relay.early = newEarlyDataWindow(opts.EarlyWindow)
		relay.earlyInitiation = opts.EarlyInitiation
		if err := relay.early.configure(quicTLS); err != nil {
			return err
		}
		quicConfig.Allow0RTT = true
	}
	relay.allow0RTT = quicConfig.Allow0RTT
	if relay.early == nil && relay.allow0RTT {
		// -rome-0rtt without -early-data: Solomon's verified early form is still served, after the handshake, once
		// per nonce (romeNonces; no ticket hooks, the listener's tickets are Rome's).
		relay.romeNonces = newEarlyData()
	}
	padTickets(quicTLS) // every ticket is a stock quic-go server's size (tlab)
	listenTLS := http3.ConfigureTLSConfig(quicTLS)
	if t := opts.datagramTickets; t != nil {
		t.bind(listenTLS, quicTLS)
	}
	quicListener, err := transport.ListenEarly(listenTLS, quicConfig)
	if err != nil {
		return err
	}
	defer quicListener.Close()
	maxAge := opts.PreAuthMaxAge
	server := &http3.Server{
		Handler:           http.HandlerFunc(relay.serveHTTP),
		EnableDatagrams:   true,
		MaxHeaderBytes:    8192,
		ReadHeaderTimeout: decoyReadHeaderTimeout,
		IdleTimeout:       opts.IdleTimeout,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			admission.serve(conn, maxAge)
			romeProbeDemand(conn, false)                        // recover-probe-relay: only a Rome session's connection probes at the ceiling
			solomonProbeDemand(conn, relay.probeCeiling, false) // and only a Solomon session's with -quic-probe-ceiling
			// The slot learns its connection only once the handshake completes; Rome's 0-RTT requests need it
			// before (rome_server.go).
			return context.WithValue(ctx, quicConnKey{}, conn)
		},
	}
	// ServeListener borrows the QUIC listener. Stop it first so a client
	// reconnecting while HTTP/3 drains cannot finish a new handshake here
	// and wait for SETTINGS that will never arrive. Closing the listener
	// unblocks ServeListener, then Close below ends the active connections.
	stop := context.AfterFunc(ctx, func() { quicListener.Close() })
	defer stop()
	err = server.ServeListener(quicListener)
	server.Close()
	return relayReadError(ctx, err)
}

// https3QUICConfig returns the QUIC configuration of the relay's listener.
func https3QUICConfig(cfg RelayConfig, opts HTTPS3Options) *quic.Config {
	config := &quic.Config{
		// The smallest QUIC allows (RFC 9000 §14.1): the handshake fits a 1280-byte path MTU, IPv6's minimum and
		// what a cellular 464XLAT path to an IPv4 server leaves (the owner's 5G); PMTUD grows it afterwards. At
		// quic-go's default 1280 the server's first flight is 1308-1328 B on the wire and such a path drops it.
		InitialPacketSize:              max(1200, SimInitialPacketSize()),
		EnableDatagrams:                true,
		CongestionControlBBR:           opts.BBRCongestionControl,
		AckDecimation:                  opts.AckDecimation, // quic-go patch 28
		HandshakeIdleTimeout:           https3HandshakeIdleTimeout,
		MaxIdleTimeout:                 max(https3IdleTimeout, cfg.IdleTimeout),
		MaxIncomingStreams:             16,
		MaxIncomingUniStreams:          8,
		InitialStreamReceiveWindow:     64 * 1024,
		MaxStreamReceiveWindow:         carrierStreamWindow,
		InitialConnectionReceiveWindow: https3InitialConnectionWindow,
		MaxConnectionReceiveWindow:     carrierConnectionWindow,
		// Windows grow past https3StreamWindow and https3ConnectionWindow only on a connection that carries an
		// authorized session or speed test upload (allowStreamWindowIncrease, allowWindowIncrease).
		AllowConnectionWindowIncrease: allowWindowIncrease,
		AllowStreamWindowIncrease:     allowStreamWindowIncrease,
		// LOSSY-5: a client's migration within its address prefix keeps the downlink window (careful_resume_relay.go).
		ResumeOnMigration: relayResumeOnMigration,
	}
	if d, ok := romeProbeCeiling(); ok && opts.Rome != nil { // a relay that serves Rome
		config.ProbeCeiling, config.ProbeCeilingWindow = d, romeProbeWindow // quic-go patch 37
	}
	config.ProbeSplit = opts.ProbeSplit // quic-go patch 46 (outage_recover.go)

	if opts.ProbeCeiling > 0 { // 断网快速恢复 (outage_recover.go): Solomon's ceiling, armed per connection
		config.ProbeCeiling, config.ProbeCeilingWindow = opts.ProbeCeiling, solomonProbeWindow
		config.ProbeCeilingJitter = opts.ProbeCeiling / 4 // quic-go patch 45: 150–250 ms at 200
	}
	// One chain, so neither setter overwrites the other: DESIGN19 R17's full-size padding (fullpad.go) for packets
	// within FullPadReach of the path's maximum, then the flow profile's sizes (2026-12 Solomon push) for the rest.
	var inner interface {
		PacketSize(size, max int, ackOnly bool) int
	}
	if profile.RelayWire() {
		inner = profile.NewWirePolicy(profile.Active(), false, 0)
	}
	switch {
	case opts.Rome != nil && romeNoFullPad(): // rome_goodput.go: experiment switch, off by default
		if inner != nil {
			config.PacketSizePolicy = romeBulkKeep{inner}
		}
	case LeanWire(): // leanwire.go: Solomon's lean wire, experiment switch, off by default
		if inner != nil {
			config.PacketSizePolicy = NewLeanBulkPolicy(inner)
		}
	case !opts.NoFullPad:
		config.PacketSizePolicy = NewFullPadPolicy(inner, nil)
	case inner != nil:
		config.PacketSizePolicy = inner
	}
	if !opts.NoServerPersona {
		config.MaxIdleTimeout = personaQUICIdleTimeout
	}
	if opts.BrowserAnswer || BrowserAnswerAll.Load() {
		config.FlightHold = browserAnswerHold // quic-go patch 55 (browser_answer.go)
	}
	if router := opts.datagramMark; router != nil {
		config.ServerHelloTap = datagramMarkTap(router.check, opts.datagramTickets)
	}
	if opts.Rome != nil {
		// Rome carries one stream per TCP flow; the persona reference allows 100 of each kind.
		config.MaxIncomingStreams, config.MaxIncomingUniStreams = 100, 100
		config.Allow0RTT = opts.Rome.opts.EarlyData
		romeGoodputQUIC(config) // rome_goodput.go: Rome's goodput switches (built-in and experimental)
	}
	if opts.SpeedTest || opts.Rome != nil {
		// Windows may grow up to speedReceiveWindow, but only on a
		// connection that carries an authorized speed test upload: every
		// other connection, the decoy's visitors and probers included, keeps
		// the stream and connection windows of a relay without the speed
		// test (allowStreamWindowIncrease, allowWindowIncrease), so the
		// option adds nothing an unauthenticated peer can measure.
		config.MaxStreamReceiveWindow = max(carrierStreamWindow, speedReceiveWindow)
		config.MaxConnectionReceiveWindow = max(carrierConnectionWindow, speedReceiveWindow)
		if opts.Rome != nil {
			config.MaxStreamReceiveWindow = max(config.MaxStreamReceiveWindow, romeStreamWindow)
			config.MaxConnectionReceiveWindow = max(config.MaxConnectionReceiveWindow, romeConnectionWindow)
		}
	}
	return config
}

// https3Admission bounds QUIC connections in total, per IP and per network.
// A connection counts as pending for its IP until its address is validated by
// Retry or by a completed handshake, so spoofed Initial packets cannot use up
// the validated per-IP allowance of the address they claim.
type https3Admission struct {
	budget    int
	perIP     int
	perPrefix int // Unauthorized validated connections per wide prefix.
	// preAuthCap bounds the unauthorized connections, so that connected
	// devices keep their room in a large budget (C A8).
	preAuthCap int
	mu         sync.Mutex
	total      int
	authorized int                // Connections that carry a session; total−authorized are unauthorized.
	pending    map[netip.Addr]int // Unfinished handshakes whose address is not validated (spoofable), per IP bucket.
	// verifiedPending counts unfinished handshakes whose first Initial's address was validated (Retry or a token),
	// per IP bucket: replayable tokens make them no more than that (connContext).
	verifiedPending map[netip.Addr]int
	// overflow counts validated newcomers admitted beyond a full room whose handshakes have not completed; at most
	// overflowCap (the per-address share), so the relay holds at most the budget plus that many connections.
	overflow, overflowCap int
	validated             map[netip.Addr]int // Validated and unauthorized, per IP bucket (authorized ones are not limited per IP).
	preAuth               map[netip.Addr]int // Validated and unauthorized, per wide prefix.
	holds                 holdCounts         // HoldConnection.
	slots                 map[*https3Slot]struct{}
	// windowBudget bounds what carrier and speed test connections' receive windows grow past
	// https3ConnectionWindow, together;
	// windowRaised is what they hold of it (https3Slot.growWindow).
	windowBudget uint64
	windowRaised atomic.Uint64
	// counters, when set, counts carrier_window_budget_full.
	counters *RelayCounters
}

// reserveWindow takes n bytes of the window budget, unless that exceeds it.
func (a *https3Admission) reserveWindow(n uint64) bool {
	for {
		raised := a.windowRaised.Load()
		if n > a.windowBudget-raised {
			return false
		}
		if a.windowRaised.CompareAndSwap(raised, raised+n) {
			return true
		}
	}
}

// newHTTPS3Admission returns the admission of a relay with budget = MaxPeers
// + preAuthBudget connections.
// perIP bounds one address's unauthorized connections, at most (and when zero
// or less, exactly) (room/2 − 1)/2, just under a quarter of the unauthorized
// room: one address's validated connections and as many handshakes in flight
// stay below the Retry threshold of half the room (PROBE-D).
func newHTTPS3Admission(budget, perIP int) *https3Admission {
	maxPeers := max(0, budget-preAuthBudget)
	preAuthCap := preAuthBudget + min(64, maxPeers/8)
	share := max(1, (preAuthCap/2-1)/2)
	if perIP > 0 {
		share = min(perIP, share)
	}
	return &https3Admission{
		budget:          budget,
		perIP:           share,
		overflowCap:     share,
		perPrefix:       min(budget, prefixConnectionFactor*share),
		preAuthCap:      preAuthCap,
		pending:         make(map[netip.Addr]int),
		verifiedPending: make(map[netip.Addr]int),
		validated:       make(map[netip.Addr]int),
		preAuth:         make(map[netip.Addr]int),
		holds:           newHoldCounts(),
		slots:           make(map[*https3Slot]struct{}),
		windowBudget:    carrierWindowBudget(),
	}
}

type https3SlotKey struct{}

type https3Slot struct {
	admission *https3Admission
	claimed   atomic.Bool
	// trm is the connection's carrier session's TCP-TERM streams while a session granted trm runs (tcp_term.go).
	trm atomic.Pointer[tcpTermSession]
	// trmGate is closed once the connection's CONNECT-UDP request has decided trm (stored above, or not granted):
	// a speculative CONNECT stream waits on it (tcp_term_speculative.go).
	trmGate trmGate
	// active counts the requests HTTP/3 is handling on the connection.
	active atomic.Int32
	// Guarded by admission.mu.
	bucket     netip.Addr // IP bucket.
	prefix     netip.Addr // Wide prefix.
	validated  bool
	authorized bool
	released   bool
	conn       *quic.Conn // Set once HTTP/3 serves the connection.
	served     time.Time
	evict      func() // Closes conn without waiting; set with it.
	// started is when the connection's first Initial arrived; abort closes it without waiting (quic-go patch 23:
	// silently while its handshake is unfinished), set at admission (connContext), so an unfinished handshake can be
	// closed (closeStalledLocked) whether or not HTTP/3 has accepted it.
	started time.Time
	abort   func()
	// verified is set when the first Initial's address was validated (Retry or a token): until served, the slot
	// counts in verifiedPending, else in pending.
	verified bool
	// overflow is set when the slot was admitted beyond a full room (connContext); it takes a served unauthorized
	// connection's place when its handshake completes (serve), and until then counts in admission.overflow.
	overflow bool
	held     connHold
	// promote runs once: it waits for the handshake, then records that HTTP/3
	// serves the connection (admission.promote). Set before HTTP/3 serves it.
	promote func() bool
	// promoteEarly is promote without the wait, for a REL-1b early request
	// that passed its authorization and the freshness cache: the relay key
	// and a single-use nonce stand in for the handshake's address validation,
	// so the request is answered at 0.5-RTT (early_relay.go). earlyConn is the
	// connection, for its Used0RTT. Both set with promote.
	promoteEarly func() bool
	earlyConn    *quic.Conn
	// window is the connection's QUIC receive window so far, minus
	// https3InitialConnectionWindow (allowWindowIncrease).
	window atomic.Uint64
	// speedUpload is set once the connection carries an authorized speed
	// test upload; its receive window may then grow to speedReceiveWindow.
	speedUpload atomic.Bool
	// carrier is set once the connection carries an authorized CONNECT-UDP session: its windows may then grow to
	// carrierStreamWindow and carrierConnectionWindow.
	carrier atomic.Bool
	// raised is what the connection's window holds of the admission's window budget; budgetFull is set the first
	// time the budget refused it a growth (carrier_window_budget_full).
	raised     atomic.Uint64
	budgetFull atomic.Bool
	closed     atomic.Bool // Set by release, before it returns raised.
	// rome is the connection's Rome state (rome_server.go), created on its first Rome-shaped request.
	rome atomic.Pointer[romeConn]
	// romeWindows is set once the connection carries a Rome session: its windows may grow to the Rome limits.
	romeWindows atomic.Bool
}

// allowWindowIncrease is quic-go's AllowConnectionWindowIncrease for the
// relay's connections: a connection's receive window may grow to
// https3ConnectionWindow, as before the speed test, or to
// speedReceiveWindow once it carries an authorized speed test upload, so the
// relay's window does not cap the upload it measures. A connection without a
// slot keeps its initial window. It must not call into conn.
func allowWindowIncrease(conn *quic.Conn, delta uint64) bool {
	slot, _ := conn.Context().Value(https3SlotKey{}).(*https3Slot)
	return slot != nil && slot.growWindow(delta)
}

// allowStreamWindowIncrease is quic-go's AllowStreamWindowIncrease (a Cuven
// patch, third_party/quic-go/CUVEN.md) for the relay's connections: a
// stream's receive window may grow to https3StreamWindow, as before the speed
// test, and past it only on a connection that carries an authorized session
// (to carrierStreamWindow) or speed test upload (to speedReceiveWindow). It
// must not call into conn.
func allowStreamWindowIncrease(conn *quic.Conn, size uint64) bool {
	if size <= https3StreamWindow {
		return true
	}
	slot, _ := conn.Context().Value(https3SlotKey{}).(*https3Slot)
	switch {
	case slot == nil:
		return false
	case slot.speedUpload.Load() && size <= speedReceiveWindow:
		return true
	case slot.romeWindows.Load() && size <= romeStreamWindow:
		return true
	case slot.carrier.Load():
		return size <= carrierStreamWindow
	}
	return false
}

// growWindow records that the connection's receive window grows by delta,
// unless that takes it past its limit. What a carrier or speed test upload
// connection grows past https3ConnectionWindow comes out of the admission's
// window budget: a growth the budget cannot cover is refused (and the
// connection counted once in carrier_window_budget_full), and the connection
// keeps what it has, at least today's auto-tune to https3ConnectionWindow,
// which needs no budget. A later, smaller growth may still fit.
func (s *https3Slot) growWindow(delta uint64) bool {
	base := uint64(https3ConnectionWindow - https3InitialConnectionWindow)
	limit := base
	if s.carrier.Load() {
		limit = carrierConnectionWindow - https3InitialConnectionWindow
	}
	if s.speedUpload.Load() {
		limit = max(limit, speedReceiveWindow-https3InitialConnectionWindow)
	}
	if s.romeWindows.Load() {
		limit = max(limit, romeConnectionWindow-https3InitialConnectionWindow)
	}
	for {
		grown := s.window.Load()
		if grown > limit || delta > limit-grown {
			return false
		}
		var need uint64 // Bytes past base, from the budget.
		if grown+delta > base {
			need = grown + delta - max(grown, base)
		}
		if need > 0 && !s.admission.reserveWindow(need) {
			if s.budgetFull.CompareAndSwap(false, true) {
				s.admission.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierWindowBudgetFull })
			}
			return false
		}
		if s.window.CompareAndSwap(grown, grown+delta) {
			s.raised.Add(need)
			if s.closed.Load() { // release ran meanwhile: give it back here, once
				s.admission.windowRaised.Add(-s.raised.Swap(0))
			}
			return true
		}
		if need > 0 {
			s.admission.windowRaised.Add(-need)
		}
	}
}

// raiseCarrierWindow raises the receive windows of an authorized CONNECT-UDP stream and its connection to
// carrierRaiseStream and carrierRaiseConnection, before the 200 (quic-go patch 22). quic-go asks
// allowStreamWindowIncrease and allowWindowIncrease as auto-tuning does, so the window budget sees the raise, and a
// refusal leaves that half at today's auto-tune.
// raiseConnectWindow raises a TCP-TERM CONNECT stream's receive window (tcp_term.go); tests replace it.
var raiseConnectWindow = raiseCarrierWindow

func raiseCarrierWindow(w http.ResponseWriter) {
	w.(http3.HTTPStreamer).HTTPStream().RaiseReceiveWindow(carrierRaiseStream, carrierRaiseConnection)
}

// windowRaiser is patch 22's RaiseReceiveWindow (TestPatch22Wired).
type windowRaiser interface {
	RaiseReceiveWindow(stream, conn uint64)
}

// The request stream has patch 22's methods: a fork without them fails the build, not the bound silently.
var (
	_ windowRaiser = (*http3.Stream)(nil)
	_ unsentStream = (*http3.Stream)(nil)
)

// unauthorizedLocked returns the number of connections without a session.
func (a *https3Admission) unauthorizedLocked() int { return a.total - a.authorized }

// requireRetry is called for Initial packets without a valid token. Retry is
// required under global load (PROBE-D): once half the room left for
// unauthorized connections is used, which one address (its share, perIP, plus
// as many handshakes in flight, under half the room) never reaches alone,
// unless authorized carriers fill nearly all of the budget (then the room left
// is small, and Retry is the load response it is meant to be).
//
// The one sanctioned exception to "Retry on global load only" (PROBE-D, R4):
// Retry is also required of an address whose handshakes that have not
// validated their address yet fill its share (a burst of parallel
// handshakes, or Initials spoofed with the address). Do not turn it into a
// refusal or a silent drop: Initials spoofed with a victim's address would
// then lock the victim out, while Retry costs the real client one round trip
// and an off-path spoofer never receives the token; the real handshakes
// validate through Retry and then take the place of the address's oldest. A
// prober that opens its connections one after another never meets either. Authorized
// connections are validated already and do not count.
func (a *https3Admission) requireRetry(addr net.Addr) bool {
	bucket := addrBucket(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unauthorizedLocked() >= max(1, min(a.preAuthCap, a.budget-a.authorized)/2) || a.pending[bucket] >= a.perIP
}

func (a *https3Admission) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	bucket := addrBucket(info.RemoteAddr)
	prefix := widePrefix(bucket)
	a.mu.Lock()
	defer a.mu.Unlock()
	// Every new connection is an unfinished handshake until HTTP/3 serves it (admission.serve, then promote), whether
	// its Initial carried a valid token or not: a token proves the address once, not this handshake, and is
	// replayable for its lifetime (the lead's PROBE-D review). An unfinished handshake counts per address (validated
	// ones apart from unvalidated ones, so Initials spoofed with an address never keep its validated handshakes out),
	// in the total and among the unauthorized, never in validated or preAuth, and admission evicts no served
	// connection for it: its place among the served, and any eviction that takes, is made when the handshake
	// completes (https3Slot.serve), so only a newcomer that finishes its handshake ever displaces anyone. A validated
	// newcomer may close an unfinished handshake that has stalled (closeStalledLocked): of its own address over the
	// share, of any address when the room is full. When the room is full and none has stalled, a validated newcomer
	// is admitted into a small overflow (overflowCap, beyond the budget) and takes a served unauthorized connection's
	// place when its handshake completes, so connections that reconnect quickly cannot keep others out. An
	// unvalidated newcomer, whose address may be spoofed, closes nothing and never overflows. The per-address limit
	// is checked first, so a refused newcomer has closed nothing.
	now := time.Now()
	verified := info.AddrVerified
	own := func(s *https3Slot) bool { return s.bucket == bucket }
	anySlot := func(*https3Slot) bool { return true }
	// Decide first, close after: a refused newcomer has closed nothing.
	overShare := verified && a.verifiedPending[bucket] >= a.perIP
	if !verified && a.pending[bucket] >= a.perIP {
		return nil, errHTTPS3Busy
	}
	full := a.total >= a.budget || a.unauthorizedLocked() >= a.preAuthCap
	if full && !verified {
		return nil, errHTTPS3Busy // an unvalidated newcomer (spoofable) closes nothing and never overflows
	}
	if !verified || !(overShare || full) {
		// Nothing to close (an unvalidated newcomer closes nothing): no scan of the slots under the mutex for an
		// Initial whose address may be spoofed (R3).
		return a.admitLocked(ctx, bucket, prefix, now, verified, false), nil
	}
	stalledOwn, stalledAny := a.countStalledLocked(now, own, 1), a.countStalledLocked(now, anySlot, 2)
	// Closing the address's own stalled handshake (over its share) frees a place; the room is then full only if it
	// still is, and needs a place no other stalled handshake gives: the overflow.
	freed := btoi(overShare)
	full = a.total-freed >= a.budget || a.unauthorizedLocked()-freed >= a.preAuthCap
	overflow := full && stalledAny <= freed
	switch {
	case overShare && stalledOwn == 0:
		return nil, errHTTPS3Busy
	case overflow && a.overflow >= a.overflowCap:
		return nil, errHTTPS3Busy
	}
	// A newcomer that closes a stalled overflow handshake takes its place in the overflow: closing it freed no
	// place within the budget.
	if overShare && a.closeStalledLocked(now, own) == closedOverflow {
		overflow = true
	}
	if full && !overflow && a.closeStalledLocked(now, anySlot) == closedOverflow {
		overflow = true
	}
	return a.admitLocked(ctx, bucket, prefix, now, verified, overflow), nil
}

// admitLocked adds the newcomer's slot as an unfinished handshake and returns its connection's context.
func (a *https3Admission) admitLocked(ctx context.Context, bucket, prefix netip.Addr, now time.Time, verified, overflow bool) context.Context {
	if overflow {
		a.overflow++
	}
	if verified {
		a.verifiedPending[bucket]++
	} else {
		a.pending[bucket]++
	}
	a.total++
	slot := &https3Slot{admission: a, bucket: bucket, prefix: prefix, started: now, verified: verified, overflow: overflow}
	a.slots[slot] = struct{}{}
	context.AfterFunc(ctx, slot.release)
	// quic-go patch 23: cancelling the returned context closes the connection, silently while its handshake is
	// unfinished, so an unfinished handshake can be closed (closeStalledLocked) from its first Initial on, even one
	// HTTP/3 never accepts (a ClientHello split over Initials, only the first sent).
	connCtx, cancel := context.WithCancelCause(context.WithValue(ctx, https3SlotKey{}, slot))
	slot.abort = func() { cancel(errStalledHandshake) }
	return connCtx
}

// countStalledLocked counts, up to limit, the unfinished handshakes closeStalledLocked could close for match.
func (a *https3Admission) countStalledLocked(now time.Time, match func(*https3Slot) bool, limit int) int {
	n := 0
	for s := range a.slots {
		if n < limit && !s.validated && s.abort != nil && now.Sub(s.started) >= stalledHandshakeAfter && match(s) {
			n++
		}
	}
	return n
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// stalledClose is what closeStalledLocked closed.
type stalledClose int

const (
	closedNone     stalledClose = iota
	closedInBudget              // a handshake within the budget: a place freed
	closedOverflow              // a handshake in the overflow: no place within the budget freed
)

// closeStalledLocked closes the oldest unfinished handshake for which match holds and that started at least
// stalledHandshakeAfter ago, and reports what it closed: only a stalled handshake goes, never a served connection.
// The age is counted from the first Initial, so it includes a Retry and any retransmitted first flight.
func (a *https3Admission) closeStalledLocked(now time.Time, match func(*https3Slot) bool) stalledClose {
	var oldest *https3Slot
	for s := range a.slots {
		if s.validated || s.abort == nil || now.Sub(s.started) < stalledHandshakeAfter || !match(s) {
			continue
		}
		if oldest == nil || s.started.Before(oldest.started) {
			oldest = s
		}
	}
	if oldest == nil {
		return closedNone
	}
	closed := closedInBudget
	if oldest.overflow {
		closed = closedOverflow
	}
	oldest.releaseLocked()
	oldest.abort()
	return closed
}

// makeRoomLocked reports whether one more validated, unauthorized connection
// from bucket fits the limits, evicting an evictable connection that is in
// the way when it does not: the oldest one with no request in progress, or
// else the oldest one. Authorized and held connections are never evicted. A
// single eviction always suffices: a connection from the same IP bucket also
// frees room in its network, in the total and among the unauthorized
// connections, and one from the same network also frees room in the total
// and among the unauthorized. countTotal is false when the connection is
// already counted in the total and among the unauthorized. With !mayEvict
// it only reports whether the connection fits without an eviction.
func (a *https3Admission) makeRoomLocked(now time.Time, bucket, prefix netip.Addr, countTotal, mayEvict bool) bool {
	var inTheWay func(*https3Slot) bool
	switch {
	case a.validated[bucket] >= a.perIP:
		inTheWay = func(s *https3Slot) bool { return s.bucket == bucket }
	case a.preAuth[prefix] >= a.perPrefix:
		inTheWay = func(s *https3Slot) bool { return s.prefix == prefix }
	case countTotal && a.total >= a.budget:
		inTheWay = func(*https3Slot) bool { return true }
	case countTotal && a.unauthorizedLocked() >= a.preAuthCap:
		inTheWay = func(*https3Slot) bool { return true }
	default:
		return true
	}
	if !mayEvict {
		return false
	}
	return a.evictLocked(now, bucket, inTheWay)
}

// evictLocked evicts the served unauthorized connection that is in the way (inTheWay) and may go: not held, served
// for preAuthEvictAfter unless it is bucket's own (PROBE-D); the oldest one with no request in progress, or else the
// oldest. It reports whether there was one.
func (a *https3Admission) evictLocked(now time.Time, bucket netip.Addr, inTheWay func(*https3Slot) bool) bool {
	var oldest, oldestIdle *https3Slot
	for s := range a.slots {
		// An address's own connections may be evicted at any age (PROBE-D); another address's only after
		// preAuthEvictAfter, so churn cannot displace them.
		young := now.Sub(s.served) < preAuthEvictAfter && s.bucket != bucket
		if s.evict == nil || s.authorized || s.held.heldLocked(now) || young || !inTheWay(s) {
			continue
		}
		if oldest == nil || s.served.Before(oldest.served) {
			oldest = s
		}
		if s.active.Load() == 0 && (oldestIdle == nil || s.served.Before(oldestIdle.served)) {
			oldestIdle = s
		}
	}
	victim := oldestIdle
	if victim == nil {
		victim = oldest
	}
	if victim == nil {
		return false
	}
	victim.releaseLocked()
	victim.evict()
	return true
}

// serve runs when HTTP/3 starts serving conn. With ListenEarly that is at
// 0.5-RTT, before the handshake has validated the client's address, so the
// slot stays pending until the handshake completes: spoofed handshakes must
// not evict validated connections (makeRoomLocked). A request can only arrive
// after that point; the CONNECT handler still runs promote first, so it never
// sees a slot that is not yet served.
func (a *https3Admission) serve(conn *quic.Conn, maxAge time.Duration) {
	slot, _ := conn.Context().Value(https3SlotKey{}).(*https3Slot)
	if slot == nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
		return
	}
	// Promotion happens once. An early attempt (REL-1b, before the handshake has validated the address) never
	// evicts another connection (R4), and when it finds no room it is not final: the client redoes its request in
	// 1-RTT, and the promotion after the handshake may evict as usual.
	var mu sync.Mutex
	var done, promoted bool
	attempt := func(mayEvict bool) bool {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			promoted = a.promote(conn, slot, maxAge, mayEvict)
			done = promoted || mayEvict
		}
		return promoted
	}
	slot.promote = func() bool {
		select {
		case <-conn.HandshakeComplete():
		case <-conn.Context().Done():
			return false
		}
		return attempt(true)
	}
	slot.promoteEarly, slot.earlyConn = func() bool { return attempt(false) }, conn
	go slot.promote()
}

// promote records that HTTP/3 serves conn, whose handshake has validated its
// address, and arms the pre-auth maximum age, a backstop for connections kept
// busy with decoy requests.
// With !mayEvict (an early request) it evicts no other connection, and when there is no room it leaves conn open.
func (a *https3Admission) promote(conn *quic.Conn, slot *https3Slot, maxAge time.Duration, mayEvict bool) bool {
	// An eviction closes as quic-go's HTTP/3 idle close does (the same code and reason phrase, PROBE-D).
	evict := func() { go conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "idle timeout") }
	if !slot.serve(conn, time.Now(), evict, mayEvict) {
		if mayEvict {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), "")
		}
		return false
	}
	age := time.Duration(float64(maxAge) * (0.9 + 0.2*rand.Float64()))
	var mu sync.Mutex
	var timer *time.Timer
	stopped := false
	var expire func()
	expire = func() {
		authorized, held := slot.preAuthState(time.Now())
		switch {
		case authorized:
		case held > 0:
			// A held connection is closed once the hold ends.
			mu.Lock()
			if !stopped {
				timer = time.AfterFunc(held, expire)
			}
			mu.Unlock()
		default:
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		}
	}
	mu.Lock()
	timer = time.AfterFunc(age, expire)
	mu.Unlock()
	context.AfterFunc(conn.Context(), func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		timer.Stop()
	})
	return true
}

// serve records that HTTP/3 serves the slot's connection, whose handshake
// has validated its address. evict closes the connection without waiting.
func (s *https3Slot) serve(conn *quic.Conn, now time.Time, evict func(), mayEvict bool) bool {
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.released {
		return false
	}
	if !s.validated {
		if !a.makeRoomLocked(now, s.bucket, s.prefix, false, mayEvict) {
			return false
		}
		// Admitted beyond a full room (the overflow; this slot counts in the total and among the unauthorized): now
		// that its handshake is complete, the newcomer takes a served unauthorized connection's place, or closes a
		// stalled handshake, if the room is still over (another may have left meanwhile). The relay thus holds at
		// most the budget plus overflowCap connections.
		// Only an overflow slot, and with the overflow left out: a handshake admitted within the budget has its
		// place, and other overflow slots (perhaps never accepted) must not make it pay for theirs.
		if s.overflow && (a.total-a.overflow >= a.budget || a.unauthorizedLocked()-a.overflow >= a.preAuthCap) {
			// Another overflow handshake is no candidate: closing it frees no place within the budget.
			other := func(o *https3Slot) bool { return o != s && !o.overflow }
			if !mayEvict || !(a.evictLocked(now, s.bucket, other) || a.closeStalledLocked(now, other) != closedNone) {
				return false
			}
		}
		if s.overflow {
			s.overflow = false
			a.overflow--
		}
		s.unpendLocked()
		a.validated[s.bucket]++
		a.preAuth[s.prefix]++
		s.validated = true
	}
	s.conn, s.served, s.evict = conn, now, evict
	return true
}

// unpendLocked takes an unfinished handshake out of its per-address count.
func (s *https3Slot) unpendLocked() {
	if s.verified {
		decrement(s.admission.verifiedPending, s.bucket)
	} else {
		decrement(s.admission.pending, s.bucket)
	}
}

// connection returns the served connection, or nil.
func (s *https3Slot) connection() *quic.Conn {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	return s.conn
}

// authorize exempts a served connection from the pre-auth maximum age and
// from eviction. It fails if the slot has already been given up.
func (s *https3Slot) authorize() bool {
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.released || s.evict == nil {
		return false
	}
	if !s.authorized {
		s.authorized = true
		a.authorized++
		decrement(a.preAuth, s.prefix)
		decrement(a.validated, s.bucket) // authorized carriers are not limited per address (CGNAT)
	}
	return true
}

// preAuthState reports whether the connection is authorized and how much
// longer a hold keeps it, or zero.
func (s *https3Slot) preAuthState(now time.Time) (authorized bool, held time.Duration) {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	if s.held.heldLocked(now) {
		held = s.held.until.Sub(now)
	}
	return s.authorized, held
}

// hold marks the connection as busy with a relay endpoint for at most d
// (HoldConnection). It fails when the connection's IP bucket already holds
// one, or the relay holds maxHeldTotal.
func (s *https3Slot) hold(now time.Time, d time.Duration) (release func(), ok bool) {
	d = min(d, maxHoldDuration)
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if d <= 0 || s.released {
		// Nothing to keep: the hold ends at once, or the connection did.
		return func() {}, true
	}
	return s.held.startLocked(&a.mu, &a.holds, s.bucket, now, d)
}

// migrate moves an authorized connection to the bucket of addr, the
// client's address after a QUIC migration (authorized connections are not
// counted per address). Unauthorized connections are not moved.
func (s *https3Slot) migrate(addr net.Addr) {
	bucket := addrBucket(addr)
	a := s.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.released || !s.validated || !s.authorized || bucket == s.bucket {
		return
	}
	s.bucket, s.prefix = bucket, widePrefix(bucket)
}

func (s *https3Slot) release() {
	s.admission.mu.Lock()
	defer s.admission.mu.Unlock()
	s.releaseLocked()
}

func (s *https3Slot) releaseLocked() {
	a := s.admission
	if s.released {
		return
	}
	s.released = true
	s.held.endLocked(&a.holds)
	// The connection is closed or closing: its windows go with it.
	s.closed.Store(true)
	a.windowRaised.Add(-s.raised.Swap(0))
	delete(a.slots, s)
	a.total--
	if !s.validated {
		s.unpendLocked()
		if s.overflow {
			s.overflow = false
			a.overflow--
		}
		return
	}
	if s.authorized {
		a.authorized--
	} else {
		decrement(a.validated, s.bucket)
		decrement(a.preAuth, s.prefix)
	}
}

func decrement(counts map[netip.Addr]int, bucket netip.Addr) {
	if counts[bucket]--; counts[bucket] <= 0 {
		delete(counts, bucket)
	}
}

type https3Relay struct {
	hub    *relayHub
	routes RouteHandler // May be nil.
	decoy  http.Handler
	early  *earlyData  // REL-1b (early_relay.go); nil: CONNECT-UDP takes no 0-RTT.
	rome   *RomeServer // May be nil.
	// probeCeiling is HTTPS3Options.ProbeCeiling > 0: an authorized Solomon session's connection probes at it.
	probeCeiling bool
	// answer is HTTPS3Options.BrowserAnswer's state (browser_answer.go); nil when off.
	answer *browserAnswer
	// coverPauseSilent is HTTPS3Options.CoverPauseSilent.
	coverPauseSilent bool
	// probeOnHeard is HTTPS3Options.ProbeOnHeard.
	probeOnHeard bool
	// allow0RTT is set when the listener accepts 0-RTT (EarlyData or Rome's -rome-0rtt): every request but
	// CONNECT-UDP and Rome's then waits for the handshake (awaitHandshake).
	allow0RTT bool
	// earlyInitiation: HTTPS3Options.EarlyInitiation.
	earlyInitiation bool
	// romeNonces: on a listener that takes 0-RTT only for Rome (-rome-0rtt), the single-use nonces of Solomon's early
	// form, which is served once the handshake completes (serveConnectUDP).
	romeNonces *earlyData
}

// serveHTTP serves one HTTP/3 request: an authorized CONNECT-UDP request,
// then an authorized speed test request, then the relay's routes, then the
// decoy.
func (h *https3Relay) serveHTTP(w http.ResponseWriter, r *http.Request) {
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	if slot != nil {
		slot.active.Add(1)
		defer slot.active.Add(-1)
	}
	r, answer := h.answer.hold(r) // -browser-answer (browser_answer.go); nil when off
	served := h.serveConnectUDP(w, r)
	if answer != nil && !answer.armed {
		answer.release() // not an authorized session: the decoy's own shape
	}
	if served || h.rome.serveH3(w, r, slot) {
		return
	}
	// REL-1b: with 0-RTT accepted, any other request (TCP-TERM, the speed test, the routes, enrollment, the decoy)
	// may be a replayed one; it is served only once the handshake has completed, which costs a genuine client
	// nothing. Rome checks its own early requests (rome_server.go: a ticket logs in once).
	if !h.awaitHandshake(r) {
		return
	}
	if h.serveConnectTCP(w, r) || h.serveConnectUDPTerm(w, r) {
		return
	}
	if h.hub.speed.serve(w, r) {
		return
	}
	// The TCP decoy's read and write timeouts, so a slow request cannot
	// hold the connection's idle timer off for longer than there.
	controller := http.NewResponseController(w)
	now := time.Now()
	_ = controller.SetReadDeadline(now.Add(decoyReadTimeout))
	_ = controller.SetWriteDeadline(now.Add(decoyWriteTimeout))
	if h.routes != nil && !isCarrierShaped(r) && h.routes.ServeRoute(w, r) {
		return
	}
	h.decoy.ServeHTTP(w, r)
}

// serveConnectTCP handles a TCP-TERM CONNECT stream (tcp_term.go) and reports whether it did: only on a connection
// whose carrier session was granted trm, with that session's authorization; anything else is the decoy's.
func (h *https3Relay) serveConnectTCP(w http.ResponseWriter, r *http.Request) bool {
	if !isConnectTCP(r) {
		return false
	}
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	if slot == nil {
		return false
	}
	trm := slot.trm.Load()
	if trm == nil {
		// r18 cold connect: a stream sent in the same flight as the CONNECT-UDP request, before that request's
		// handler stored the session (tcp_term_speculative.go). Anything else stays the decoy's.
		var refused bool
		if trm, refused = h.awaitSpeculative(w, r, slot); refused {
			return true
		}
		if trm == nil {
			return false
		}
	}
	authorization, ok := trm.awaitAuthorization(r.Context())
	if !ok || authorization == "" {
		// An early session with no bearer to compare: still unknown after tcpTermAuthorizationWait (the stream is
		// 1-RTT data, so the handshake is complete and only the bearer's computation can still be pending), not
		// computable (""), or the session or this request ended. This connection's carrier session was authorized,
		// so the answer is 503 (the device sends the flow through WireGuard), never the decoy's: a client without
		// the trmRefused defence resets the app's connection on a decoy answer.
		h.hub.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTCPRefused })
		refuseConnect(w, http.StatusServiceUnavailable)
		return true
	}
	if !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte(authorization)) {
		return false
	}
	trm.serveConnectTCP(w, r, w.(http3.HTTPStreamer).HTTPStream())
	return true
}

// serveConnectUDP handles an authorized CONNECT-UDP request and reports
// whether it did. Any other request, including one with a wrong path or
// authorization, is left to the decoy.
func (h *https3Relay) serveConnectUDP(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodConnect || r.Proto != ConnectUDPProtocol || r.TLS == nil ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get(http3.CapsuleProtocolHeader) != ConnectUDPCapsuleValue {
		return false
	}
	entry := h.hub.ring.lookupH3(r.URL.EscapedPath())
	if entry == nil {
		return false
	}
	key, ok := entry.copyKey()
	if !ok {
		return false
	}
	defer clear(key)
	// REL-1b: the early form (early_relay.go) only with -early-data; otherwise
	// it is a wrong key like any other.
	bearer := r.Header.Get("Authorization")
	var nonce [EarlyNonceSize]byte
	romeEarly := false
	if h.early == nil && h.allow0RTT && IsHTTPS3EarlyAuthorization(bearer) {
		// The listener takes 0-RTT for Rome (-rome-0rtt) but has no -early-data. A verified early form that does not
		// verify is a wrong key like any other. One that does waits for the handshake before any answer, as the decoy
		// does (Rome's own early logins do not wait: a ticket logs in once, rome_server.go): without -early-data's single-use tickets a replayed 0-RTT flight is accepted
		// again, but it never completes the handshake, so it gets no answer and no count, and no replay can tell a
		// verified early form from any other request. A genuine one, sent in this connection's 0-RTT, is then
		// served with its nonce admitted once, as on an -early-data relay (no extra round trip for 快速恢复连接);
		// anything else gets 425 and the client redoes it in 1-RTT.
		n, err := VerifyHTTPS3EarlyAuthorization(key, bearer, r.Header.Get(ClientHeader))
		if err != nil {
			return false
		}
		if !h.awaitHandshake(r) {
			return true
		}
		slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
		if h.romeNonces == nil || slot == nil || slot.earlyConn == nil ||
			!slot.earlyConn.ConnectionState().Used0RTT || !h.romeNonces.admitNonce(n) {
			earlyTooEarly.Add(1)
			h.hub.counters.tooEarly()
			http.Error(w, "too early", http.StatusTooEarly)
			return true
		}
		nonce, romeEarly = n, true
	}
	early := romeEarly || h.early != nil && IsHTTPS3EarlyAuthorization(bearer)
	if early && !romeEarly {
		var err error
		if nonce, err = VerifyHTTPS3EarlyAuthorization(key, bearer, r.Header.Get(ClientHeader)); err != nil {
			return false
		}
	} else if !early {
		if authorization, err := HTTPS3Authorization(key, *r.TLS); err != nil ||
			!hmac.Equal([]byte(authorization), []byte(bearer)) {
			return false
		}
	}
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	var conn *quic.Conn
	if slot != nil {
		switch {
		case romeEarly:
			// Checked above, after the handshake.
			if !slot.promoteEarly() {
				earlyTooEarly.Add(1)
				h.hub.counters.tooEarly()
				http.Error(w, "too early", http.StatusTooEarly)
				return true
			}
		case early:
			// REL-1b: only on a connection whose 0-RTT was accepted, and only
			// once per nonce; then promoted without waiting for the handshake.
			if slot.earlyConn == nil || !slot.earlyConn.ConnectionState().Used0RTT {
				return false
			}
			if !h.early.admitNonce(nonce) {
				earlyTooEarly.Add(1)
				h.hub.counters.tooEarly() // descriptive: a replayed early flight can drive it (R2), so not carrier_refused
				http.Error(w, "too early", http.StatusTooEarly)
				return true
			}
			if !slot.promoteEarly() {
				// No room without evicting another connection (R4): redo in 1-RTT, after the handshake.
				earlyTooEarly.Add(1)
				h.hub.counters.tooEarly()
				http.Error(w, "too early", http.StatusTooEarly)
				return true
			}
		case slot.promote != nil:
			slot.promote()
		}
		conn = slot.connection()
	}
	if conn == nil {
		return false
	}
	if !slot.claimed.CompareAndSwap(false, true) {
		http.Error(w, "one CONNECT-UDP stream per connection", http.StatusConflict)
		h.hub.counters.refused()
		return true
	}
	defer slot.claimed.Store(false)
	if !h.hub.acquire() {
		http.Error(w, "relay busy", http.StatusServiceUnavailable)
		h.hub.counters.refused()
		return true
	}
	defer h.hub.release()
	if !slot.authorize() {
		http.Error(w, "relay busy", http.StatusServiceUnavailable)
		h.hub.counters.refused()
		return true
	}
	slot.carrier.Store(true) // its windows may now grow to the carrier bounds
	raiseCarrierWindow(w)
	solomonProbeDemand(conn, h.probeCeiling, true) // 断网快速恢复 (outage_recover.go); nothing without it
	solomonProbeOnHeard(conn, h.probeOnHeard)      // the reactive probe (quic-go patch 58), this session's connection only
	// From here the connection is exempt from the pre-auth maximum age and
	// from eviction, so it must not outlive this stream: every way out
	// closes it.
	stream := w.(http3.HTTPStreamer).HTTPStream()
	carrier := &h3EnvelopeConn{
		conn: conn, stream: stream, slot: slot, queue: newH3SessionQueue(), silence: h.coverSilence(),
		writer: &limitedDatagramWriter{stream: stream, prefix: 1 + quicvarint.Len(uint64(stream.StreamID()/4)),
			payload: conn.MaxDatagramPayload, counters: h.hub.counters,
			backlog: func() int {
				stats := conn.ConnectionStats()
				return CapsuleBacklog(stats.CongestionWindow, stats.SmoothedRTT)
			}},
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	client, valid, granted, relayHeader := h.hub.negotiate(r.Header.Get(ClientHeader))
	// DESIGN17 E4: the granted downlink controller, or no grant (downlink_cc.go).
	var earlyCC NegSet
	if early {
		// An early session's controller is installed once its handshake is confirmed (patch 19 refuses a change
		// before): applyDownlinkWhenConfirmed below. Relay-X goes out with the 200, before that, so it never names it
		// (no claim of a controller not running yet); the session keeps the grant itself.
		earlyCC = granted.bits & downlinkCC
		granted, relayHeader = h.hub.withdrawDownlinkCC(granted, relayHeader)
	} else {
		granted, relayHeader = h.hub.applyDownlinkCC(conn, granted, relayHeader)
	}
	defer h.hub.claim(entry, client, valid, cancel)()
	leave, ok := h.hub.join(entry, cancel)
	if !ok {
		h.hub.counters.refused()
		carrier.reject(http3.ErrCodeRequestRejected)
		return true
	}
	defer leave()
	var codec *Codec
	var err error
	if early {
		codec, err = NewHTTPS3EarlyCodec(key, nonce, stream.StreamID())
		carrier.early = &earlyGate{conn: conn, codec: codec, initiation: h.earlyInitiation}
		if err == nil {
			upgradeWhenConfirmed(ctx, conn, key, stream.StreamID(), codec, grantedV4(granted))
		}
	} else {
		codec, err = grantedV4(granted).sessionCodecWithFlight(key, TLSSessionFromState(*r.TLS), stream.StreamID())
	}
	if err != nil {
		h.hub.counters.refused()
		carrier.reject(http3.ErrCodeRequestRejected)
		return true
	}
	if granted.bits.Has(NegRC) || granted.bits.Has(NegOrd) {
		// R18 reliable carriage: the downlink goes as capsules (rc), or as LOSSY-1 SeqData released in order (ord),
		// under the loss-tolerant controller (an early session's once its handshake is confirmed: patch 19 refuses
		// a change before).
		carrier.reliable.Store(granted.bits.Has(NegRC))
		carrier.ordered.Store(granted.bits.Has(NegOrd))
		h.hub.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierReliable })
		if !early {
			h.hub.applyReliableDownlink(conn, granted)
		} else {
			go func() {
				select {
				case <-conn.HandshakeComplete():
					h.hub.applyReliableDownlink(conn, granted)
				case <-ctx.Done():
				}
			}()
		}
	}
	// Gated reliable carriage (gated_carriage.go): the writer gates the download; no controller changes.
	carrier.gated.Store(granted.bits.Has(NegRCG))
	if granted.bits.Has(NegTrm) && h.hub.tcpTerm != nil {
		// TCP-TERM: this session's CONNECT streams, on this connection only, while it runs. Stored before the 200
		// goes out: a client may send its first CONNECT right after reading it, and must not find no session (404).
		// The session's CONNECT streams carry the exporter-bound bearer (wg's sideAuthorization). An early session
		// was admitted by the early form, which no CONNECT stream carries: its bearer is computed from the
		// connection's TLS state once the handshake is confirmed, and its streams wait for that (a stream compared
		// with the early form was the decoy's, and the device reset the app's connection).
		var trm *tcpTermSession
		if early {
			trm = h.hub.tcpTerm.newPendingSession(ctx)
			exporterKey := slices.Clone(key)
			go func() {
				defer clear(exporterKey)
				trm.authorizeWhenConfirmed(ctx, conn.HandshakeComplete(), func() (string, error) {
					return HTTPS3Authorization(exporterKey, conn.ConnectionState().TLS)
				})
			}()
		} else {
			trm = h.hub.tcpTerm.newSession(ctx, bearer)
		}
		trm.repeat.Store(granted.bits.Has(NegDup)) // LOSSY-E's flow-start copy, on its CONNECT streams too
		if granted.bits.Has(NegUtm) && h.hub.udpTerm != nil {
			trm.grantUDP(h.hub.udpTerm) // UDP-TERM (udp_term.go): before the session is visible to its requests
		}
		slot.trm.Store(trm)
		if n := TCPTermRaiseStreams.Load(); n > 0 {
			// quic-go patch 27 (TCP-TERM.md): the listener's 16 concurrent streams (kept for every unauthenticated
			// connection) hold a 50-connection page to 15 flows at a time; an authorized trm session gets the
			// session's own bound. The MAX_STREAMS frame is sent after authorization (an early session's, once
			// 1-RTT keys exist: quic-go queues it).
			conn.RaiseMaxIncomingStreams(min(n, tcpTermSessionStreams))
		}
		slot.trmGate.decide()
		defer func() { slot.trm.CompareAndSwap(trm, nil); trm.close() }()
		if !early {
			// The loss-tolerant downlink controller, also before the 200, so the session's first downlink bytes use it.
			h.hub.applyTrmDownlink(conn, granted)
		}
	}
	slot.trmGate.decide() // without trm: a waiting speculative stream gets its 503 now
	w.Header().Set(http3.CapsuleProtocolHeader, ConnectUDPCapsuleValue)
	relayHeader.set(w.Header())
	setRelayPadding(w.Header(), h.hub.firstFlightPadding)
	if answer := flightAnswerOf(r); answer != nil && !early {
		// -browser-answer: the 200 waits for the first envelope back, then both leave as the decoy's answer.
		answer.armed = true
		carrier.answer = answer
	}
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		carrier.reject(http3.ErrCodeRequestCanceled)
		return true
	}
	if early {
		earlySessions.Add(1)
		// carrier_sessions counts an early session once its handshake completes: a replayed first flight never
		// completes one, so it is never counted as a session.
		go func() {
			select {
			case <-conn.HandshakeComplete():
				h.hub.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSessions })
			case <-ctx.Done():
			}
		}()
	} else {
		h.hub.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierSessions })
	}
	var trmDone <-chan struct{} // LOSSY-5: an early session's TCP-TERM controller installed (or given up)
	if granted.bits.Has(NegTrm) && h.hub.tcpTerm != nil {
		// TCP-TERM: a loss-tolerant downlink controller (an early session's once its handshake is confirmed: patch 19
		// refuses a change before); the session's CONNECT streams were set up before the 200.
		if early && earlyCC == 0 {
			trmDone = h.hub.applyTrmDownlinkWhenConfirmed(ctx, conn, granted, conn.HandshakeComplete())
		}
	}
	if earlyCC != 0 {
		// The early session's granted downlink controller (bb1, bb3, tcc), not the relay-wide -quic-cc for its whole
		// life; a failed switch falls back to what a session without the grant gets (TCP-TERM's, or the guard).
		trmDone = h.hub.applyDownlinkWhenConfirmed(ctx, conn, granted, earlyCC, conn.HandshakeComplete())
	} else {
		// DESIGN19 LOSSY-3/4: a session with no downlink controller of its own sends under the policer/bloat guard.
		h.hub.applyGuardDownlink(ctx, conn, granted, early)
	}
	// LOSSY-5: careful resume of the downlink, after any controller install above (patch 19 restarts it).
	if resume := startRelayResume(ctx.Done(), conn, key); resume != nil && trmDone != nil {
		go func() {
			select {
			case <-trmDone:
				resume.arm()
			case <-ctx.Done():
			}
		}()
	}
	h.hub.runSession(ctx, cancel, carrier, codec, granted)
	return true
}

// h3EnvelopeConn carries one CONNECT-UDP stream's envelopes in HTTP
// Datagrams, with DATAGRAM capsules on the stream as the fallback.
type h3EnvelopeConn struct {
	conn   *quic.Conn
	stream *http3.Stream
	writer *limitedDatagramWriter
	// queue holds the envelopes for the writer goroutine. quic-go blocks
	// SendDatagram once 32 datagrams wait, so writing from the session's
	// loops would stall them; through the queue a congested client path
	// drops early (CoDel) instead, and the upstream socket is always read.
	queue *sendq.Queue
	slot  *https3Slot
	// early holds an early session's envelopes after the first until its
	// handshake completes (REL-1b, early_relay.go); nil otherwise.
	early *earlyGate
	// migrationChecked is when the client's address was last checked, in
	// Unix nanoseconds.
	migrationChecked atomic.Int64
	closed           sync.Once
	// reliable: this session's downlink goes as capsules on the request stream (R18 reliable carriage, granted
	// NegRC; reliable_carriage.go).
	reliable atomic.Bool
	// ordered: the session runs LOSSY-1 with ordered release (granted NegOrd; fec_order.go).
	ordered atomic.Bool
	// gated: the session was granted rcg (gated_carriage.go): data envelopes ride the stream while the download is
	// lossy and backlogged.
	gated atomic.Bool
	// gateState is the writer's lane now, for the session's loss repair and flow-start copies (GatedState).
	gateState GatedState
	// silence is cover-pause-silent's state (outage_recover.go); nil without the switch.
	silence *coverSilence
	// answer is -browser-answer's hold (browser_answer.go), released once the first envelope back is written;
	// answered is set by the session as it sends a Data envelope; nil when off. The writer goroutine owns answer.
	answer   *flightAnswer
	answered atomic.Bool
}

// answerReady implements the session's -browser-answer hook: a Data envelope is on its way.
func (c *h3EnvelopeConn) answerReady() { c.answered.Store(true) }

// reliableBacklog is the unsent stream data a reliable downlink leaves in quic-go (ReliableBacklog).
func (c *h3EnvelopeConn) reliableBacklog() int {
	if c.conn == nil {
		return reliableMinBacklog
	}
	stats := c.conn.ConnectionStats()
	return ReliableBacklog(stats.CongestionWindow, stats.SmoothedRTT)
}

func (c *h3EnvelopeConn) serve(ctx context.Context, incoming chan<- inbound) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var writer sync.WaitGroup
	writer.Go(func() { c.writeLoop(ctx.Done()) })
	defer writer.Wait()
	var capsules sync.WaitGroup
	capsules.Go(func() {
		defer cancel()
		parser := http3.NewCapsuleParser(CapsuleReader(c.stream))
		var scratch [MaxDatagramSize]byte
		for {
			packet, err := ReadConnectUDPCapsule(parser, scratch[:])
			if err != nil {
				return
			}
			if !c.early.admit(ctx, packet) { // REL-1b: only the probe goes before the handshake
				return
			}
			c.received()
			select {
			case incoming <- inbound{packet: bytes.Clone(packet), capsule: true}:
			case <-ctx.Done():
				return
			}
		}
	})
	for {
		packet, err := c.stream.ReceiveDatagram(ctx)
		if err != nil {
			break
		}
		envelope, ok := ParseConnectUDPDatagram(packet)
		if ok && !c.early.admit(ctx, envelope) { // REL-1b: only the probe goes before the handshake
			break
		}
		c.received()
		if ok {
			select {
			case incoming <- inbound{packet: envelope}:
			default:
			}
		}
	}
	// The capsule reader may wait on the stream, which only the close ends.
	c.close()
	capsules.Wait()
}

// received follows a QUIC migration of the client at most once per
// migrationCheckInterval (SPEC4 §6.3).
func (c *h3EnvelopeConn) received() {
	now := time.Now().UnixNano()
	last := c.migrationChecked.Load()
	if now-last < int64(migrationCheckInterval) || !c.migrationChecked.CompareAndSwap(last, now) {
		return
	}
	c.slot.migrate(c.conn.RemoteAddr())
}

// send queues envelope for the writer goroutine; a full queue drops it. The
// connection keeps envelope.
func (c *h3EnvelopeConn) send(envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return errFrame
	}
	c.queue.PushData(envelope) // Dropped when full.
	return nil
}

// sendStream is send for an envelope that rides the reliable request stream (R18 reliable carriage); it reports
// false when the session was not granted rc (the caller then sends it as usual).
func (c *h3EnvelopeConn) sendStream(envelope []byte) bool {
	if !c.reliable.Load() || len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return false
	}
	c.queue.PushDataTag(envelope, tagStream) // Dropped when full.
	return true
}

// full reports whether a data envelope would be dropped now (relayHub seals only when it would not: CPU per GB
// under overload, Solomon push). A drop it reports is counted as a queue overflow.
func (c *h3EnvelopeConn) full() bool { return c.queue.DataFull() }

// sendCover queues envelope behind any data; it reports false when the cover
// queue is full. The connection keeps envelope.
func (c *h3EnvelopeConn) sendCover(envelope []byte) bool { return c.sendCoverAs(envelope, 0) }

// sendCoverAs is sendCover for an envelope sized as a Data message of asData bytes: the writer sends it the way it
// sends such a data envelope (P6, reliable_carriage.go).
func (c *h3EnvelopeConn) sendCoverAs(envelope []byte, asData int) bool {
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return false
	}
	return c.queue.PushCoverTag(envelope, CoverTag(asData))
}

// writeLoop hands the queued envelopes to quic-go, data first, until done.
func (c *h3EnvelopeConn) writeLoop(done <-chan struct{}) {
	var datagram [1 + MaxDatagramSize]byte
	var rttUpdated time.Time
	var capsule []byte
	lossy := NewLossyMeter()
	var lossStats func() (uint64, uint64)
	if lossy != nil {
		lossStats = ConnLossStats(c.conn)
	}
	var gate *GatedMeter // rcg (gated_carriage.go); nil: not granted
	var gateStats func() GatedStats
	if c.gated.Load() && c.conn != nil {
		gate, gateStats = NewGatedMeter(), ConnGatedStats(c.conn)
	}
	gateStream, _ := any(c.stream).(ReliableStream)
	gatedNow := false // the lane of the envelope before this one
	for {
		envelope, cover, tag, ok := c.queue.PopTag(done)
		if !ok {
			return
		}
		if gate != nil {
			// The sender's own state (gatemeter): on the stream lane its unsent bytes, on the DATAGRAM lane a send
			// queue that is not empty although the writer just took from it.
			busy := c.queue.DataQueued() > 0
			if gatedNow {
				busy = gateStream != nil && gateStream.UnsentBytes() >= GatedStreamBusy
			}
			now := time.Now()
			gate.Busy(now, busy)
			gatedNow = gate.Reliable(now, gateStats)
			c.gateState.Set(gatedNow, gate.Loss())
		}
		if now := time.Now(); now.Sub(rttUpdated) >= sendq.RTTUpdate {
			rttUpdated = now
			rtt := c.conn.ConnectionStats().SmoothedRTT
			if c.reliable.Load() || c.ordered.Load() || reliableAll.Load() {
				rtt *= time.Duration(ReliableAQMScale()) // the inner round trip behind loss recovery (reliable_carriage.go)
			}
			c.queue.SetRTT(rtt)
		}
		data := false
		if c.answer != nil && !cover {
			data = c.answered.Load()
			c.answer.beforeEnvelope() // -browser-answer: the second datagram waits for its gap
		}
		switch {
		case cover && CoverFollowsData() && (reliableAll.Load() || tag&tagStream != 0 && c.reliable.Load() || gatedNow || lossy.ReliableFor(len(envelope), time.Now(), lossStats)):
			// P6 (reliable_carriage.go): cover a data envelope of its size would ride the stream as rides it too;
			// without room it is dropped, never sent another way.
			if rs, ok := any(c.stream).(ReliableStream); ok {
				SendCoverCapsule(rs, envelope, c.reliableBacklog(), &capsule)
			}
		case cover:
			// Context ID 0, then the envelope; never a capsule.
			_ = c.writer.SendDatagram(datagram[:1+copy(datagram[1:], envelope)])
		case tag&tagStream != 0 || reliableAll.Load():
			// R18 reliable carriage (reliable_carriage.go): the envelope goes as a capsule on the request stream.
			if rs, ok := any(c.stream).(ReliableStream); ok {
				SendReliable(rs, envelope, c.reliableBacklog, done, &capsule)
				c.writer.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierCapsulesSent })
			} else {
				_ = SendConnectUDP(c.writer, envelope)
			}
		case gatedNow: // rcg: every data envelope while the session is lossy and backlogged (gated_carriage.go)
			_, _ = SendConnectUDPCapsule(c.writer, envelope) // best effort, as the lossy capsule lane: over the backlog bound it is dropped
		case lossy.ReliableFor(len(envelope), time.Now(), lossStats): // CUVEN_R18_LOSSY_CAPSULE (lossy_capsule.go); nil: off
			_, _ = SendConnectUDPCapsule(c.writer, envelope)
		default:
			_ = SendConnectUDP(c.writer, envelope)
		}
		if c.answer != nil && !cover && c.answer.afterEnvelope(data) {
			c.answer = nil // -browser-answer (browser_answer.go): the answer's 2 datagrams are decided
		}
		c.queue.Written()
	}
}

// maxEnvelope is the largest envelope that goes as one QUIC DATAGRAM now: the live room (patch 20) when the
// connection reports one, else MaxDatagramSize, and never above what a refusal taught the writer. With the live room
// a split session splits from the first full-size packet instead of sending capsules until the first refusal.
func (c *h3EnvelopeConn) queueDrops() (overflow, codel uint64) { return c.queue.Drops() }

func (c *h3EnvelopeConn) maxEnvelope() int {
	room := c.writer.maxEnvelope(time.Now())
	if c.conn != nil {
		if live := c.conn.MaxDatagramPayload() - c.writer.prefix; live > 0 {
			room = min(room, live)
		}
	}
	return room
}

func (c *h3EnvelopeConn) busy() bool {
	if c.queue.Waiting() {
		return true
	}
	stats := c.conn.ConnectionStats()
	return cover.Congested(stats.SmoothedRTT, stats.MinRTT) || c.silence.silent(stats, time.Now())
}

func (c *h3EnvelopeConn) close() { c.reject(http3.ErrCodeNoError) }

// reject cancels the stream and closes the connection with code.
func (c *h3EnvelopeConn) reject(code http3.ErrCode) {
	c.closed.Do(func() {
		c.stream.CancelRead(quic.StreamErrorCode(code))
		c.stream.CancelWrite(quic.StreamErrorCode(code))
		_ = c.conn.CloseWithError(quic.ApplicationErrorCode(code), "")
	})
}

// limitedDatagramWriter remembers the largest envelope the QUIC connection
// accepted as a datagram, so padding does not push packets onto the stream.
// Writes come from the connection's writer goroutine only; maxEnvelope may
// run concurrently.
type limitedDatagramWriter struct {
	stream DatagramWriter
	prefix int // Quarter stream ID and context ID bytes in each datagram.
	limit  atomic.Pointer[datagramLimit]
	// payload is the connection's largest DATAGRAM payload now (quic-go patch 20's Conn.MaxDatagramPayload, which
	// follows PMTUD); nil: unknown. Before any DatagramTooLargeError the envelope limit follows it, so padding never
	// pushes an early envelope past what fits and into a capsule.
	payload func() int
	// counters counts capsules dropped for want of stream credit (PROBE-E carrier_capsule_dropped); nil: none.
	counters *RelayCounters
	// backlog is the most stream data a capsule may leave unsent (CapsuleBacklog at the connection's rate); nil
	// (tests) does not bound it.
	backlog func() int
}

// The capsule backlog bound (hs throughput spec A, lead decision 3), the relay's downstream half: a larger window
// must remove only the slow-start burst drops, not trade drops for a standing queue. A capsule that would leave more
// than max(64 KiB, 50 ms at the connection's rate) unsent on the request stream is dropped and counted, as a full
// window drops it. The client bounds its upstream capsules the same way (wg/https3.go).
const (
	minCapsuleBacklog   = 64 << 10
	capsuleBacklogDelay = 50 * time.Millisecond
)

// CapsuleBacklog is the bound for a connection whose congestion window is cwnd bytes at smoothed RTT srtt: its rate
// (cwnd per srtt) for capsuleBacklogDelay, at least minCapsuleBacklog.
func CapsuleBacklog(cwnd uint64, srtt time.Duration) int {
	if srtt <= 0 {
		return minCapsuleBacklog
	}
	return max(minCapsuleBacklog, int(min(float64(cwnd)*float64(capsuleBacklogDelay)/float64(srtt), 1<<30)))
}

// unsentStream is quic-go patch 22's UnsentBytes: stream data written and never sent (the next frame and a blocked
// write), not lost data queued for retransmission. Counting retransmissions collapsed transfers on a lossy path (a
// slow-start loss burst became a burst of capsule drops; hs measured on blackhole-1400), so by the lead's decision
// only new data counts, on the client and the relay alike.
type unsentStream interface {
	UnsentBytes() int
}

type datagramLimit struct {
	envelope int
	learned  time.Time
}

func (w *limitedDatagramWriter) maxEnvelope(now time.Time) int {
	limit := w.limit.Load()
	if limit == nil || now.Sub(limit.learned) >= datagramLimitLifetime {
		if w.payload != nil {
			if p := w.payload(); p > w.prefix {
				return min(MaxDatagramSize, p-w.prefix)
			}
		}
		return MaxDatagramSize
	}
	return limit.envelope
}

func (w *limitedDatagramWriter) SendDatagram(data []byte) error {
	err := w.stream.SendDatagram(data)
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok { // no heap target per datagram
		w.limit.Store(&datagramLimit{envelope: max(1, int(tooLarge.MaxDatagramPayloadSize)-w.prefix), learned: time.Now()})
	}
	return err
}

func (w *limitedDatagramWriter) TryWriteAll(data []byte) error {
	var err error
	if s, ok := w.stream.(unsentStream); ok && w.backlog != nil && s.UnsentBytes()+len(data) > w.backlog() {
		err = quic.ErrWouldBlock // over the backlog bound: dropped as a full window drops it
	} else {
		err = w.stream.TryWriteAll(data)
	}
	if err == nil {
		w.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierCapsulesSent })
	}
	if errors.Is(err, quic.ErrWouldBlock) {
		// SendConnectUDP drops the capsule (best-effort UDP): counted, for the operator and the throughput lab.
		w.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierCapsuleDropped })
	}
	return err
}
