// Package wg runs an in-memory WireGuard device over the Cuven UDP relay.
package wg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/ackthin"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"golang.zx2c4.com/wireguard/device"
)

const (
	startupTimeout = 16 * time.Second
	relayTimeout   = 4 * time.Second
	wireGuardMTU   = (cuventransport.MaxPayloadSize - device.MessageTransportSize) / 16 * 16
	// envelopeOverhead is the fixed size a version 3 envelope adds to its
	// payload.
	envelopeOverhead = cuventransport.MaxDatagramSize - cuventransport.MaxPayloadSize
)

var (
	errCertificatePin = errors.New("Cuven HTTPS/3 certificate does not match the pinned SHA-256 fingerprint")
	errStaleHandshake = errors.New("WireGuard peer has not completed a handshake recently")
	errRelayClosed    = errors.New("Cuven relay connection closed")
)

// Config describes one Cuven WireGuard profile. Every envelope uses version 3,
// so the relay must run version 3 as well.
type Config struct {
	Endpoint string
	// AlternateEndpoints are the profile's alternate relay endpoints: numeric "host:port" addresses of the same
	// relay identity and keys (备用服务器地址, alternates.go). They are used only while EnableAlternateRelays is on,
	// and only when the primary endpoint looks IP-blocked. Empty by default.
	AlternateEndpoints []string
	PrivateKey         string
	PeerPublicKey      string
	PresharedKey       string
	TransportKey       string
	// HTTPS3 carries the envelopes over an authenticated CONNECT-UDP
	// request. ServerName overrides the TLS server name taken from
	// Endpoint; without a pin the certificate must be valid for it and
	// chain to RootCAs, where nil selects the platform trust store.
	HTTPS3     bool
	ServerName string
	RootCAs    *x509.CertPool
	// CertificatePin, when set, is the SHA-256 digest of the DER encoding of
	// the HTTPS/3 relay's leaf certificate and alone authenticates the relay:
	// the leaf must match it, and neither the chain nor the host name is
	// checked, so RootCAs is ignored and a self-signed certificate on a bare
	// IP address can be used. It requires HTTPS3.
	CertificatePin []byte
	// SizePolicy chooses the padded length of each envelope the client
	// sends. Nil selects cuventransport.DefaultSizePolicy.
	SizePolicy cuventransport.SizePolicy
	// Carriers lists the carriers the tunnel may use, the preferred one first. Nil means
	// [CarrierHTTPS3, CarrierTCP] with HTTPS3 and [CarrierUDP] without. CarrierHTTPS3 and
	// CarrierTCP require HTTPS3; CarrierUDP requires !HTTPS3; no carrier may appear twice.
	// The order is the transport preference (传输方式):
	//   - [CarrierHTTPS3, CarrierTCP], 自动: QUIC first and TCP after its head start, or TCP
	//     first on a network where QUIC is impaired; the throttle controller may move the
	//     tunnel between them after measuring both (carriers_throttle.go).
	//   - [CarrierTCP, CarrierHTTPS3], 优先 TCP: TCP first, QUIC only when TCP fails; while
	//     on QUIC the tunnel retries TCP with the upgrade backoff and returns to it. A relay
	//     without the TCP carrier makes it behave as 自动 without the move to TCP.
	//   - [CarrierHTTPS3], 仅 HTTPS/3: QUIC only; the controller may only move QUIC to a
	//     new source port.
	//   - [CarrierTCP]: TCP only.
	Carriers []Carrier
	// Hint is the physical path the first sockets bind to; the zero Hint follows the default route.
	Hint netpath.Hint
	// SessionCaches keeps per-profile resumption, carrier memory and cover state; nil gives
	// the tunnel its own.
	SessionCaches *SessionCaches
	// Obfuscation is the traffic obfuscation level; the zero value is cover.Off.
	Obfuscation cover.Level
	// Throttle, when set, replaces the throttle controller's parameters;
	// nil selects the parameters UseThrottle set, or DefaultThrottleParams.
	// Open rejects parameters the controller cannot work with.
	Throttle *ThrottleParams
	// Negotiate holds the WP-NEG positions the client asks HTTPS relays for
	// (ClientFeatures.Bits). A relay grants at most these; the carriers'
	// relay features report what it granted. Zero asks for nothing, which
	// behaves exactly as before WP-NEG.
	Negotiate cuventransport.NegSet
	// MachineDigest is the cm item: the digest of the client's cover
	// machine definitions, zero for the built-in machines.
	MachineDigest [cuventransport.MachineDigestSize]byte
	// DownstreamShaping asks HTTPS relays for DESIGN12-U6 (NEG bit shp,
	// the 实验性功能 row 「下行整形」): a relay started with
	// -shape then sizes its downstream envelopes with the provable channel.
	// Tunnel.RelayGranted reports whether it did (已授予/未授予).
	DownstreamShaping bool
	// RawUDPPostQuantum turns on DESIGN15 I12a for the raw UDP carrier
	// (后量子前向安全, 实验性): before any WireGuard packet the client and
	// the relay agree a session key with X25519 and ML-KEM-768, and the
	// carrier fails closed (ErrPostQuantumUnavailable) when the relay
	// completes no exchange. It does nothing on HTTPS carriers, whose
	// envelope key already comes from the hybrid TLS exporter.
	RawUDPPostQuantum bool
	// TunnelCC is the tunnel congestion controller (DESIGN17 E7, 实验性):
	// HTTPS/3 asks the relay for it as the session's downlink controller
	// (NEG tcc or bb3), and the client's own sender uses it for upload.
	TunnelCC TunnelCC
	// FairQueue queues inner packets per flow before encryption (FQ-TUNNEL U, fairqueue.go; 实验性, off by
	// default). EnableFairQueue also turns it on.
	FairQueue bool
	// AddressRace (DESIGN19 REL-A, 实验性) races the relay's addresses RFC 8305
	// style, 250 ms apart and families interleaved, instead of one after
	// another. Client only; nothing changes on the wire. It helps the HTTPS
	// carriers, whose phase 1 is a handshake; with the raw UDP carrier phase
	// 1 only opens a socket, so the first address always wins it and the
	// race behaves as the sequential order.
	AddressRace bool
	// InitialJunk (owner plan A7, 实验性, off by default) sends one small datagram of random bytes before the
	// HTTPS/3 carrier's first QUIC Initial on each new socket (netpath.DialQUICJunk), so an on-path parser that keys
	// on a flow's first packet does not see a QUIC Initial there. Browsers never do this, so it is a visible
	// difference from the QUIC persona, which is why it stays off.
	InitialJunk bool
	// TCPTermination (TCP-TERM, DECISIONS #7, 实验性, off by default) terminates the device's new TCP connections at
	// the client and carries each as an HTTP/3 CONNECT stream to a relay that grants trm (tcpterm.go). Only while
	// Mode is ModeStandard (the core-side gate, R1): in any other mode trm is never asked for and nothing is split;
	// Tunnel.SetMode applies a change.
	TCPTermination bool
	// UDPTermination (UDP-TERM, docs/design/UDP-TERM.md, 实验性, off by default), with TCPTermination in 标准:
	// the device's non-DNS UDP flows are terminated too, each carried as one CONNECT-UDP request to a relay that
	// grants utm (udpterm.go). Lab switch: CUVEN_R18_UDPTERM=1 (UDPTermFromEnv).
	UDPTermination bool
	// Mode is the app's effective protection mode, for TCP-TERM's gate. The zero value is not 标准.
	Mode Mode
	// NoACKShape turns off 确认包整形 (DESIGN19 anti-classification, on by default; core/internal/ackthin Holder):
	// a busy inner TCP flow's pure ACKs wait at most 2 ms and are merged, one sent per 2–3 segments acknowledged,
	// so the upstream matches plain HTTP/3's ACK rate. The mobile engine sets it outside 标准 and on the opt-out.
	NoACKShape bool
	// SequentialCarriers (C1/C3) never runs two connection attempts toward the relay at once: the second carrier
	// starts only after the first failed, and the relay's addresses are tried one after another (AddressRace is
	// ignored). For networks where parallel attempts toward one destination trip detectors; off races as before.
	SequentialCarriers bool
	// FlowDuplication (DESIGN19 LOSSY-E, 实验性, off by default) sends one
	// spaced copy of the WireGuard messages that start flows (handshakes,
	// inner TCP SYN, QUIC Initial, DNS) and of a burst's last message, on
	// the HTTPS/3 carrier only, within 3 % of the bytes sent. The receiver's
	// WireGuard replay window drops the copies; nothing on the wire is new.
	// The app must not set it in 高安全 or 智能. It sends nothing while the
	// 混淆 level 2 delay line holds data (copies bypass the delay line).
	FlowDuplication bool
	// FlowFairQueue (DESIGN19 REL-4 part 1, flow_sched.go; the app's default is on) tags each uplink envelope with
	// its inner flow: flow starts (SYN, QUIC Initial, DNS, a flow's first packets, WireGuard handshakes) are never
	// dropped by the send queue's CoDel or a full queue, and on the HTTPS/3 carrier the queue is FQ-CoDel over the
	// inner flows, flow starts first, so a new flow never waits behind a bulk upload. Off, the queue is one FIFO.
	FlowFairQueue bool
	// EnvelopeV4 (ENVELOPE-V4, 实验性, off by default) asks an HTTPS/3 relay for the version 4 envelope (NEG
	// ev4): 21 B of overhead per packet instead of 47 B, under a per-request key. A client without hardware AES
	// asks for ChaCha20-Poly1305 (e4c). The early data of 快速恢复连接 stays version 3. The ask is made only when
	// HTTPS/3 is configured (Config.HTTPS3); it then covers the TCP carrier too, which sends the r-form bearer.
	EnvelopeV4 bool
	// ReliableDownload (高安全's download under loss; DESIGN19 §3 #1, docs/research/solomon-loss2.md §1) asks an
	// HTTPS/3 relay for NEG rc: the relay sends this session's downlink as DATAGRAM capsules on the request stream
	// under plain BBRv1, so QUIC recovers carrier loss and the inner TCP sees delay instead of loss. The upload is
	// unchanged: DATAGRAMs under the connection's own controller (NewReno in 高安全). The relay still carries only
	// WireGuard ciphertext. A relay that does not grant rc changes nothing.
	ReliableDownload bool
	// ReliableGated (智能 under loss; gated.go) asks an HTTPS/3 relay for NEG rcg: each side sends its data envelopes
	// on the request stream only while its direction is lossy and backlogged, and as DATAGRAMs otherwise. Loss
	// repair, duplicates and the controllers stay as configured. Ignored with ReliableDownload (rc is asked alone).
	// A relay that does not grant rcg changes nothing.
	ReliableGated bool
	// LossRepair (DESIGN19 LOSSY-1, 实验性, off by default) asks an HTTPS/3 relay for NEG fec: Data messages go as
	// SeqData envelopes with repairs sized to the loss the relay measures, and a bounded retransmission. The app
	// must not set it in 高安全 or 智能. A relay that does not grant it changes nothing.
	LossRepair bool
	// QUICAckDecimation makes the HTTPS/3 carrier acknowledge the relay's bulk downstream every 10 packets or a
	// quarter RTT instead of every 2 (quic-go patch 28; SetQUICAckDecimation turns it on for every tunnel).
	QUICAckDecimation bool
	// CCChooser picks the controller for TunnelCCAuto at each HTTPS/3
	// carrier connection (decide's 自动, E5); nil means NewReno.
	CCChooser func() TunnelCC
	// PQPresharedKeyRotation turns on DESIGN15 I12b for HTTPS carriers
	// (后量子前向安全, 实验性): before the first WireGuard handshake, and
	// every two hours, the client and the relay's root helper rotate the
	// peer's pre-shared key with ML-KEM-768 (package pqpsk). It fails
	// closed: against a relay that does not grant pqr, or when the rotation
	// fails, Open returns ErrPostQuantumUnavailable and nothing is sent
	// inside the tunnel. It requires HTTPS3.
	PQPresharedKeyRotation bool
	// PQInCarrierOnly, with PQPresharedKeyRotation, keeps the rotation on
	// the carrier connection (DESIGN19 PRIV-1: the relay grants pqi and the
	// carrier's TLS key exchange is X25519MLKEM768; request and answer are
	// padded). Without it a rotation the carrier cannot carry uses the
	// separate connection (pqr), which an observer can tell apart; with it
	// such a rotation fails closed (ErrPostQuantumUnavailable). The app should
	// set it in 智能 and 高安全 (handoff/wire.md); nothing sets it yet.
	PQInCarrierOnly bool
	// PQRotateAlongside (后量子前向安全, built into 标准 and 智能; pq_alongside.go): when the relay grants pqr, the
	// first rotation is sent alongside the first WireGuard handshake rather than before it, so the connect costs no
	// round trip and 握手合并 and the speculative first flight stay on; once its answer arrives the session
	// re-handshakes on the rotated key, then rotates every two hours. It does not fail closed: without the grant, or
	// when the first rotation fails, the session runs on the static key (PostQuantumRotated reports which).
	// PQInCarrierOnly applies to it as to PQPresharedKeyRotation. Ignored with PQPresharedKeyRotation.
	PQRotateAlongside bool
	// PQEarlyIfGranted (后量子前向安全, built into 高安全) is PQPresharedKeyRotation when the relay grants pqr: the
	// rotation before the first handshake, failing closed if it fails. A relay without the grant leaves the session
	// on the static key (an old relay keeps working; PostQuantumRotated reports it). Like PQPresharedKeyRotation it
	// turns 握手合并 off, since the handshake must wait for the rotation.
	PQEarlyIfGranted bool
	// RelayGrantedSpeculative is the app's word that this relay granted NEG spc the last time it connected
	// (Tunnel.RelayGranted; one bit the app keeps per saved server, the core stores nothing). With
	// SetSpeculativeFirstFlight on, in 标准 with TCPTermination, Open then returns after the HTTPS/3 handshake and
	// the device's first TCP connections leave in the same flight as the carrier request
	// (tcpterm_speculative.go). False, or the switch off: Open is unchanged.
	RelayGrantedSpeculative bool
}

// carriers validates Carriers and applies its default.
func (c Config) carriers() ([]Carrier, error) {
	if c.Carriers == nil {
		if c.HTTPS3 {
			return []Carrier{CarrierHTTPS3, CarrierTCP}, nil
		}
		return []Carrier{CarrierUDP}, nil
	}
	if len(c.Carriers) == 0 {
		return nil, errors.New("at least one Cuven carrier is required")
	}
	var listed [4]bool // indexed by Carrier
	for _, carrier := range c.Carriers {
		switch carrier {
		case CarrierHTTPS3, CarrierTCP:
			if !c.HTTPS3 {
				return nil, errors.New("the HTTPS/3 and TCP carriers require Cuven HTTPS/3")
			}
		case CarrierUDP:
			if c.HTTPS3 {
				return nil, errors.New("the UDP carrier cannot be used with Cuven HTTPS/3")
			}
		default:
			return nil, errors.New("unknown Cuven carrier")
		}
		if listed[carrier] {
			return nil, errors.New("a Cuven carrier is listed twice")
		}
		listed[carrier] = true
	}
	return c.Carriers, nil
}

// healthConfig controls the checks that close an open tunnel. Tests shorten it.
type healthConfig struct {
	minInterval time.Duration
	maxInterval time.Duration
	timeout     time.Duration
	// staleAfter is the largest accepted age of the latest WireGuard
	// handshake. An active session rekeys every two minutes and WireGuard
	// rejects keys older than three minutes, so an older handshake means
	// the peer no longer answers even if the relay still does.
	//
	// The default of 200 s leaves little margin when the client is the
	// responder of the current keypair: wireguard-go then rekeys only when
	// the server receives data after 165 s (RejectAfterTime - KeepaliveTimeout
	// - RekeyTimeout) or the client sends after 180 s (RejectAfterTime). If
	// the keepalive that would trigger the server's rekey is lost, the next
	// one follows 25 s later, so the handshake can reach about 205 s plus a
	// round trip without a fault and a check in that window reconnects a
	// working tunnel. The value is fixed by the specification.
	staleAfter time.Duration
	// quicIdle and quicKeepAlive configure the HTTPS/3 carrier's QUIC
	// connection. quic-go closes it when it received nothing for the
	// smaller of quicIdle and the relay's value (30 s with the relay's
	// server persona, X5 P4b, matching what clients announce), so the
	// effective timeout is normally 30 s. An idle connection sends a PING
	// quicKeepAlive after the last packet it received (at most half the
	// effective timeout). The carrier manager replaces a carrier that
	// closed.
	quicIdle      time.Duration
	quicKeepAlive time.Duration
	// udpKeepAlive bounds how long an idle tunnel on the plain UDP carrier
	// goes without an envelope from the relay, as quicKeepAlive does on
	// HTTPS/3. Nothing else arrives there on an idle tunnel: the relay only
	// answers probes, neither wireguard-go nor kernel WireGuard answers a
	// keepalive, and the server sets no persistent keepalive. Without it,
	// the acknowledgments of health probes, up to maxInterval apart, would
	// be all an idle tunnel receives. When half of udpKeepAlive passes
	// without an envelope or a pending health probe, the client sends a
	// probe, so on a reachable relay an envelope follows the previous one
	// within about udpKeepAlive. Zero disables it.
	udpKeepAlive time.Duration
	// outage is how long the tunnel may go without a carrier while a path
	// is usable before it fails and the app reconnects.
	outage time.Duration
	// stormHealthy is how long the tunnel must go without a recovery for the reconnect storm guard to start afresh
	// (carriers_supervise.go stormState).
	stormHealthy time.Duration
	// relayIdle is the relay's -idle-timeout for TCP and UDP sessions (its default): REL-B's wake redial treats a
	// longer sleep as having outlasted the session.
	relayIdle time.Duration
	// upgradeAfter is the first delay before a TCP carrier tries QUIC again;
	// it doubles up to 10 minutes and resets after healthyAfter of healthy
	// QUIC.
	upgradeAfter time.Duration
	healthyAfter time.Duration
	// throttleWindow is the length of one assessment window of the throttle
	// controller (carriers_throttle.go). A window starts with the first send
	// after the previous one ended, so windows run only while there is
	// traffic.
	throttleWindow time.Duration
	// switchDwell is how long the controller waits after any carrier change
	// or remedy before it acts again.
	switchDwell time.Duration
	// trialWindow is how long a TCP A/B carries the traffic on TCP before
	// the controller compares the rates.
	trialWindow time.Duration
	// verdictBase is the life of a first verdict of the controller on a
	// network, the shortest time between two TCP A/Bs there and between two
	// source-port changes of one carrier. The n-th verdict of the same kind
	// in a row lives verdictBase·2^(n−1), at most verdictMax.
	verdictBase time.Duration
	verdictMax  time.Duration
	// suspectLoss, minPackets, shapedDelay and trialGain are the throttle
	// controller's thresholds (carriers_throttle.go); the defaults are the
	// constants of the same names.
	suspectLoss float64
	minPackets  uint64
	// minLost (DESIGN12 TR1) is how many lost packets a direction needs
	// besides minPackets before its loss counts; 0 is the built-in rule.
	minLost     uint64
	shapedDelay time.Duration
	trialGain   float64
}

var defaultHealth = healthConfig{
	minInterval:    15 * time.Second,
	maxInterval:    35 * time.Second,
	timeout:        8 * time.Second,
	staleAfter:     200 * time.Second,
	quicIdle:       30 * time.Second,
	quicKeepAlive:  10 * time.Second,
	udpKeepAlive:   10 * time.Second,
	outage:         20 * time.Second,
	stormHealthy:   10 * time.Second,
	relayIdle:      60 * time.Second,
	upgradeAfter:   30 * time.Second,
	healthyAfter:   5 * time.Minute,
	throttleWindow: 10 * time.Second,
	switchDwell:    60 * time.Second,
	trialWindow:    15 * time.Second,
	verdictBase:    5 * time.Minute,
	verdictMax:     2 * time.Hour,
	suspectLoss:    suspectLoss,
	minPackets:     assessMinPackets,
	shapedDelay:    shapedDelay,
	trialGain:      trialGain,
}

type Tunnel struct {
	device *device.Device
	tun    *memoryTUN
	// ackHold holds and merges the device's pure TCP ACKs (Config.NoACKShape); nil sends each at once.
	ackHold *ackthin.Holder
	dup     *flowDuplicator // LOSSY-E, nil when off
	bind    *relayBind
	// mgr owns the carriers and replaces them under the device.
	mgr *carrierManager
	obf *clientObfuscation
	// flowStart pads new inner TCP connections' first data packets (flowstart.go).
	flowStart flowStart
	cancel    context.CancelFunc
	health    healthConfig
	// failure records why the tunnel closed itself.
	failure atomic.Pointer[error]
	// pqRotated is set once the session's pre-shared key has been rotated with ML-KEM-768 (either mode).
	pqRotated atomic.Bool
}

// peerKeys holds decoded WireGuard keys so they can be cleared in one place.
type peerKeys struct {
	private   [32]byte
	public    [32]byte
	preshared [32]byte
	hasPSK    bool
}

func (k *peerKeys) clear() {
	clear(k.private[:])
	clear(k.preshared[:])
}

// Open authenticates the relay and the WireGuard peer before returning. The
// tunnel replaces a failed carrier by itself under the same WireGuard
// session. It closes when ctx is canceled, Close is called, the peer's
// handshake goes stale, or no carrier could be connected for the outage
// budget (20 s while a network is usable).
func Open(ctx context.Context, cfg Config, mtu int) (*Tunnel, error) {
	return open(ctx, cfg, mtu, defaultHealth)
}

func open(ctx context.Context, cfg Config, mtu int, health healthConfig) (*Tunnel, error) {
	return openWith(ctx, cfg, mtu, health, nil)
}

// openWith is open with replaced carrier dialers, for tests.
func openWith(ctx context.Context, cfg Config, mtu int, health healthConfig, dialers *carrierDialers) (*Tunnel, error) {
	if mtu < 1280 || mtu > wireGuardMTU {
		return nil, fmt.Errorf("Cuven tunnel MTU must be between 1280 and %d", wireGuardMTU)
	}
	health, err := cfg.throttleHealth(health)
	if err != nil {
		return nil, err
	}
	if len(cfg.CertificatePin) != 0 {
		if !cfg.HTTPS3 {
			return nil, errors.New("a certificate pin requires Cuven HTTPS/3")
		}
		if len(cfg.CertificatePin) != sha256.Size {
			return nil, errors.New("certificate pin must be a 32-byte SHA-256 digest")
		}
	}
	carriers, err := cfg.carriers()
	if err != nil {
		return nil, err
	}
	if !cfg.Obfuscation.Valid() {
		return nil, errors.New("invalid obfuscation level")
	}

	// background is set when the opening's second part runs past this call (the speculative first flight): it then
	// owns the keys, the startup context and the cleanup.
	background := false
	var keys peerKeys
	defer func() {
		if !background {
			keys.clear()
		}
	}()
	if keys.private, err = decodeKey(cfg.PrivateKey); err != nil {
		return nil, errors.New("invalid WireGuard private key")
	}
	if keys.public, err = decodeKey(cfg.PeerPublicKey); err != nil {
		return nil, errors.New("invalid WireGuard peer public key")
	}
	sharedKey, err := decodeKey(cfg.TransportKey)
	if err != nil {
		return nil, errors.New("invalid Cuven relay key")
	}
	defer func() {
		if !background {
			clear(sharedKey[:])
		}
	}()
	if cfg.PresharedKey != "" {
		if keys.preshared, err = decodeKey(cfg.PresharedKey); err != nil {
			return nil, errors.New("invalid WireGuard preshared key")
		}
		keys.hasPSK = true
	}
	// The carriers need the relay key for every reconnect.
	relayKey := slices.Clone(sharedKey[:])
	var udpCodec *cuventransport.Codec
	if !cfg.HTTPS3 {
		udpCodec, err = cuventransport.NewCodecVersion(relayKey, cuventransport.Version3)
		if err != nil {
			return nil, err
		}
		udpCodec = udpCodec.WithSizePolicy(cfg.SizePolicy)
	}

	starting, stopStart := context.WithTimeout(ctx, startupTimeout)
	defer func() {
		if !background {
			stopStart()
		}
	}()
	endpoints, err := resolveEndpoints(starting, cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if len(endpoints) == 0 {
		return nil, errors.New("Cuven relay did not resolve to a usable address")
	}
	caches := cfg.SessionCaches
	if caches == nil {
		caches = NewSessionCaches()
	}
	m := newCarrierManager(cfg.Endpoint, endpoints, cfg.Hint, caches, health)
	if alternatesOn.Load() {
		m.alt.primaries = slices.Clone(endpoints)
		m.alt.set(parseAlternateEndpoints(cfg.AlternateEndpoints))
	}
	// DESIGN15 I2b / DESIGN19 REL-1a, 握手合并 (wg/opening.go): not with the post-quantum PSK rotation, which needs
	// the relay before the first handshake.
	m.opening = newTunnelOpeningScheduler(coalescing.Load() && !cfg.PQPresharedKeyRotation && !cfg.PQEarlyIfGranted)
	m.relayID = relayFingerprint(relayKey)
	// The Solomon push: REL-A runs by default (addressRaceDefault); Config.AddressRace still turns it on alone.
	m.addressRace = (cfg.AddressRace || !addressRaceOff.Load()) && !cfg.SequentialCarriers
	m.sequentialCarriers = cfg.SequentialCarriers
	host, _, _ := net.SplitHostPort(cfg.Endpoint)
	if _, err := netip.ParseAddr(host); err != nil {
		m.resolveOnReconnect = true
	}
	m.setCarriers(carriers)
	obf := newClientObfuscation(cfg.Obfuscation, caches.cover, func() (bool, bool) {
		hint := m.currentHint()
		return hint.Expensive(), hint.Constrained()
	}, m)
	m.obf = obf
	quicKeepAlive := health.quicKeepAlive
	persistentKeepalive := 25
	if obf.ownsKeepalives() {
		quicKeepAlive, persistentKeepalive = 0, 0
	}
	// The speculative first flight (tcpterm_speculative.go): Open returns once the first HTTPS/3 request flight is
	// written, and the rest of the opening completes in the background.
	early := earlyReady(cfg, carriers, m.opening.coalescing())
	var flight func(*https3Pending) func(*https3Carrier)
	if early {
		m.flightWritten = make(chan struct{})
		flight = m.firstFlight
	}
	features := cuventransport.ClientFeatures{
		SessionID:     carrierSessionID(relayKey, &keys.private),
		CoverLevel:    int(cfg.Obfuscation),
		Bits:          (pqBits(cfg) | m.opening.bits() | alternateBits()) &^ 1,
		MachineDigest: cfg.MachineDigest,
		// PSKEpoch (pqe=) is reserved and always zero (REGISTRY §1).
	}
	m.dial = carrierDialers{
		quic: func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error) {
			// The tunnel congestion controller, resolved once per carrier
			// connection (自动 asks its chooser here): the NEG bits and the
			// upload controller follow the same answer.
			resolved := cfg
			resolved.TunnelCC = resolveTunnelCC(cfg)
			scoped := caches.forEndpoint(endpoint)
			pending, err := dialHTTPS3(ctx, https3Options{
				headStart:     m.headStart,
				endpoint:      endpoint,
				authority:     cfg.Endpoint,
				serverName:    cfg.ServerName,
				roots:         cfg.RootCAs,
				pin:           cfg.CertificatePin,
				relayKey:      relayKey,
				policy:        cfg.SizePolicy,
				hint:          hint,
				junk:          cfg.InitialJunk,
				ackDecimation: carrierAckDecimation(cfg),
				trm:           m.trm.wanted,
				gated:         cfg.ReliableGated && !cfg.ReliableDownload,
				innerIdle:     m.innerIdle,
				innerWait:     m.waitInner,
				innerPark:     m.waitInnerOrBeat,
				gated:         cfg.ReliableGated && !cfg.ReliableDownload,
				flight:        flight,
				idleTimeout:   health.quicIdle,
				keepAlive:     quicKeepAlive,
				sessionCache:  scoped.quicTLS,
				tokenStore:    scoped.tokens,
				persona:       scoped.persona,
				cacheScope:    scoped.scope,
				client:        m.trm.features(quicFeatures(cfg, resolved.TunnelCC, features)),
				cc:            resolved.TunnelCC,
			})
			if err != nil {
				return nil, err
			}
			return pending, nil
		},
		tcp: func(ctx context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error) {
			carrier, err := dialTCPCarrier(ctx, tcpDialOptions{
				endpoint:     endpoint,
				authority:    cfg.Endpoint,
				serverName:   tlsServerName(cfg.Endpoint, cfg.ServerName),
				roots:        cfg.RootCAs,
				pin:          cfg.CertificatePin,
				relayKey:     relayKey,
				policy:       cfg.SizePolicy,
				hint:         hint,
				sessionCache: caches.forEndpoint(endpoint).utls,
				// ev4 only toward a relay known to know it (envelope_v4.go tcpFeatures).
				client: tcpFeatures(features, m.relayID+"|"+endpoint.String()),
			})
			if err != nil {
				return nil, err
			}
			return tcpPending{carrier}, nil
		},
		udp: func(_ context.Context, endpoint netip.AddrPort, hint netpath.Hint) (pendingCarrier, error) {
			carrier, err := dialUDPCarrier(endpoint, hint, udpCodec)
			if err != nil {
				return nil, err
			}
			return udpPending{carrier: carrier, pq: cfg.RawUDPPostQuantum}, nil
		},
	}
	if dialers != nil {
		m.dial = *dialers
	}

	// The WireGuard endpoint only labels the peer; the manager chooses the
	// relay address.
	wgEndpoint := endpoints[0]
	tun := newMemoryTUN(mtu)
	if cfg.FairQueue || fairQueue.Load() {
		tun.enableFQ(m) // FQ-TUNNEL U (fairqueue.go)
	}
	m.innerReceived = tun.written.Load
	m.trm = newTCPTerm(cfg, m, tun, relayKey, mtu)
	setFullPadMode(cfg.Mode) // DESIGN19 R17 (wg/fullpad.go)
	bind := newRelayBind(wgEndpoint, m)
	bind.opening = m.opening
	devTUN, devBind, dup := withFlowDuplication(flowDuplication(cfg), mtu, m, tun, bind)
	devTUN = withFlowScheduling(cfg.FlowFairQueue, mtu, m, devTUN, bind)
	dev := device.NewDevice(devTUN, devBind, device.NewLogger(device.LogLevelSilent, ""))
	simKeepDevice(dev) // a no-op outside the sim build (tunnel_sim.go)
	lifetime, cancel := context.WithCancel(ctx)
	applied := false
	abort := func() {
		cancel()
		m.shutdown()
		dev.Close()
	}
	defer func() {
		if !applied && !background {
			abort()
		}
	}()
	// The device runs before the peer exists, so nothing is sent before a
	// carrier is authorized.
	if err := dev.Up(); err != nil {
		return nil, err
	}
	if m.opening.coalescing() {
		// The initiation must exist before the request flight: the bind holds it while no carrier is up, and the
		// first carrier sends it in its flight or right after authorization (finish).
		if err := configurePeer(dev, wgEndpoint, &keys, persistentKeepalive); err != nil {
			return nil, errors.New("could not configure WireGuard peer")
		}
		if obf.ownsKeepalives() {
			// Without a persistent keepalive, adding the peer starts no handshake: start it, so the
			// initiation exists for the request flight.
			if peer := dev.LookupPeer(keys.public); peer != nil {
				peer.SendKeepalive()
			}
		}
	}
	t := &Tunnel{device: dev, tun: tun, bind: bind, mgr: m, obf: obf, cancel: cancel, health: health, dup: dup}
	shapeACKs := func() {
		if !cfg.NoACKShape {
			t.ackHold = ackthin.NewHolder(0, 0, func(p []byte) error { return tun.inject(t.flowStart.pad(p, tun.mtu)) })
			t.ackHold.SetSegment(tun.mtu - 40)
		}
	}
	// complete is the opening from the first carrier on: the race, authorization, the WireGuard handshake and the
	// supervisors. It runs before Open returns, except with the speculative first flight.
	complete := func(starting context.Context) error {
		first, err := m.connectAny(starting, cfg.Hint, false)
		if err != nil {
			return err
		}
		m.install(first, swapFirst)
		m.trm.endSpeculation() // from here tcpTerm.granted serves
		if afterFirstInstall != nil {
			afterFirstInstall()
		}
		// An initiation held after the carrier's flight and before its install goes now.
		if held := m.opening.take(); held != nil {
			m.sendWireGuard([][]byte{held})
		}
		var rotator *pqRotator
		if cfg.HTTPS3 && first.conn.relayFeatures().Granted(cuventransport.NegPQR) {
			if rotator, err = newPQRotator(cfg, m, relayKey, &keys); err != nil {
				return err
			}
			defer rotator.clear()
		}
		// pqEarly: rotate before the first handshake (PQPresharedKeyRotation, or PQEarlyIfGranted with the grant). Not
		// "early", which is the speculative opening's flag in the enclosing scope (shapeACKs below reads it).
		pqEarly := cfg.PQPresharedKeyRotation || cfg.PQEarlyIfGranted && rotator != nil
		if pqEarly {
			// Fail closed: no rotation, no WireGuard packet.
			if rotator == nil {
				return errPQRotation
			}
			psk, err := rotator.rotate(starting)
			if err != nil {
				return errors.Join(ErrPostQuantumUnavailable, err)
			}
			copy(keys.preshared[:], psk)
			clear(psk)
			keys.hasPSK = true
			t.pqRotated.Store(true)
		}
		crash.Go("wg/tunnel:585 obf.run", func() { obf.run(lifetime) })
		// Adding the peer with a persistent keepalive sends the first
		// handshake now, over the carrier (when coalescing, it was added before
		// the dial).
		if !m.opening.coalescing() {
			if err := configurePeer(dev, wgEndpoint, &keys, persistentKeepalive); err != nil {
				return errors.New("could not configure WireGuard peer")
			}
		}
		alongside := rotator != nil && cfg.PQRotateAlongside && !pqEarly
		if alongside {
			// pq_alongside.go: its own copy of the keys, since rotator is cleared when Open returns.
			r := *rotator
			r.dh, r.static = bytes.Clone(rotator.dh), bytes.Clone(rotator.static)
			crash.Go("wg/tunnel t.rotateAlongside", func() { t.rotateAlongside(lifetime, &r, keys.public) })
		}
		if peer := dev.LookupPeer(keys.public); peer != nil {
			// Look the peer up on each use rather than keeping peer.SendKeepalive:
			// a held *device.Peer closes a cycle through wireguard-go's queue
			// finalizers (finalizer fn -> device -> bind -> manager -> Peer ->
			// queue), so a closed tunnel would never be freed. After device.Close
			// the lookup finds nothing. shutdown also clears this.
			public := keys.public
			keepalive := func() {
				if m.hib.on.Load() {
					return // R18 prototype: nothing is sent while hibernated
				}
				if p := dev.LookupPeer(public); p != nil {
					p.SendKeepalive()
				}
			}
			m.peerKeepalive.Store(&keepalive)
			// R18 prototype (carriers_hibernate.go): wireguard-go's own persistent keepalive stops while hibernated.
			setKeepalive := func(seconds int) {
				if seconds < 0 {
					seconds = persistentKeepalive
				}
				if dev.LookupPeer(public) == nil {
					return
				}
				_ = dev.IpcSet("public_key=" + hex.EncodeToString(public[:]) + "\nupdate_only=true\npersistent_keepalive_interval=" +
					strconv.Itoa(seconds) + "\n")
			}
			m.hib.setKeepalive.Store(&setKeepalive)
			if obf.ownsKeepalives() {
				peer.SendKeepalive()
			}
		}
		if rotator != nil && !pqEarly && !alongside {
			// A relay may still hold a rotated key for this device from a
			// session with the switch on: restore the static key when the first
			// handshake is slow to come. The goroutine has its own copy of the
			// keys, since rotator is cleared when Open returns.
			reverter := *rotator
			reverter.dh, reverter.static = bytes.Clone(rotator.dh), bytes.Clone(rotator.static)
			go func() {
				defer crash.Guard("wg/tunnel:618")
				defer reverter.clear()
				select {
				case <-time.After(pqRevertAfter):
				case <-starting.Done():
					return
				}
				if last, err := lastHandshake(dev); err == nil && last == 0 {
					_ = reverter.revert(starting)
				}
			}()
		}
		rescueCtx, stopRescue := context.WithCancel(starting)
		rescued := make(chan struct{})
		initiate := func() {
			// A fresh initiation now: wireguard-go sends at most one per 5 s, and the first may have reached the server
			// (resending it would be a replay). Before the first handshake the peer has no session to lose, so it is
			// added again, which resets that limit, and its first initiation goes on the new carrier.
			// With the PQ rotator its revert may change the peer's key meanwhile: the peer is kept, and the next
			// initiation waits for wireguard-go's own retransmission.
			if rotator == nil {
				dev.RemovePeer(keys.public)
				if configurePeer(dev, wgEndpoint, &keys, persistentKeepalive) != nil {
					return
				}
			}
			if p := dev.LookupPeer(keys.public); p != nil {
				p.SendKeepalive()
			}
		}
		go func() {
			defer crash.Guard("wg/tunnel:648")
			defer close(rescued)
			m.rescueStartup(rescueCtx, dev, initiate)
		}()
		watch, err := waitForHandshake(starting, dev)
		stopRescue()
		<-rescued // The supervisor owns the carrier from here.
		if err != nil {
			return err
		}

		if !early {
			shapeACKs()
		}
		context.AfterFunc(lifetime, dup.stop)
		m.fail = func(err error) {
			t.failure.Store(&err)
			t.device.Close()
		}
		applied = true
		if pqEarly {
			periodic := *rotator
			periodic.dh, periodic.static = bytes.Clone(rotator.dh), bytes.Clone(rotator.static)
			crash.Go("wg/tunnel:666 t.rotatePeriodically", func() { t.rotatePeriodically(lifetime, &periodic, keys.public) })
		}
		crash.Go("wg/tunnel:668 m.supervise", func() { m.supervise(lifetime) })
		crash.Go("wg/tunnel:669 t.monitor", func() { t.monitor(lifetime, watch) })
		if m.allowed[CarrierUDP] {
			if interval := t.udpKeepAliveInterval(cfg.Obfuscation); interval != nil {
				crash.Go("wg/tunnel:672 t.keepAlive", func() { t.keepAlive(lifetime, interval) })
			}
		}
		return nil
	}
	if !early {
		if err := complete(starting); err != nil {
			return nil, err
		}
		return t, nil
	}
	// The speculative first flight. The Tunnel is whole before it is shared; the opening's context also ends when
	// the tunnel is closed.
	shapeACKs()
	m.trm.prewarm()
	opening, stopOpening := context.WithCancel(starting)
	stopOnClose := context.AfterFunc(lifetime, stopOpening)
	background = true
	done := make(chan error, 1)
	go func() {
		defer crash.Guard("wg/tunnel: speculative opening")
		err := complete(opening)
		if err != nil {
			// Refuse first: endSpeculation forgets the link, and reset could then no longer cancel the streams
			// still waiting for an answer, leaving their device flows to whatever the netstack's close does.
			m.trm.refuseSpeculation()
		}
		m.trm.endSpeculation()
		if err != nil {
			// As a tunnel that fails later: the reason is kept, the device closes and Done is closed.
			if lifetime.Err() == nil {
				t.failure.Store(&err)
			}
			m.trm.reset()
			abort()
		}
		keys.clear()
		clear(sharedKey[:])
		stopOnClose()
		stopOpening()
		stopStart()
		done <- err
	}()
	select {
	case <-m.flightWritten:
		// The opening may have failed at the same moment: then it is an error of Open, as without the switch.
		select {
		case err := <-done:
			if err != nil {
				return nil, err
			}
		default:
		}
		return t, nil
	case err := <-done:
		if err != nil {
			return nil, err
		}
		return t, nil
	}
}

// tcpPending adapts the TCP carrier's phase 2 to the race.
type tcpPending struct{ carrier *tcpCarrier }

func (p tcpPending) authorize(ctx context.Context) (carrierConn, *cuventransport.Codec, error) {
	codec, err := p.carrier.authorize(ctx)
	if err != nil {
		_ = p.carrier.Close()
		return nil, nil, err
	}
	return p.carrier, codec, nil
}

func (p tcpPending) abandon() { p.carrier.abandon() }

// carrierKind implements coalescer.
func (p tcpPending) carrierKind() Carrier { return CarrierTCP }

func (p tcpPending) zeroRTT() bool { return false }

// authorizeCoalesced implements coalescer: the TCP carrier sends no early probe, only the initiation.
func (p tcpPending) authorizeCoalesced(ctx context.Context, _, initiation []byte) (carrierConn, *cuventransport.Codec, error) {
	codec, err := p.carrier.authorizeCoalesced(ctx, initiation)
	if err != nil {
		_ = p.carrier.Close()
		return nil, nil, err
	}
	return p.carrier, codec, nil
}

// tlsServerName is the TLS server name for an endpoint: serverName when set,
// else the endpoint's host.
func tlsServerName(endpoint, serverName string) string {
	if serverName != "" {
		return serverName
	}
	host, _, _ := net.SplitHostPort(endpoint)
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.WithZone("").String()
	}
	return host
}

// carrierSessionID is HMAC-SHA256(relayKey, "cuven/carrier-session/v1" ||
// X25519(private, basepoint))[:16]: stable for one device configuration and
// unlinkable without the relay key.
func carrierSessionID(relayKey []byte, private *[32]byte) [cuventransport.SessionIDSize]byte {
	var id [cuventransport.SessionIDSize]byte
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return id
	}
	mac := hmac.New(sha256.New, relayKey)
	mac.Write([]byte("cuven/carrier-session/v1"))
	mac.Write(key.PublicKey().Bytes())
	copy(id[:], mac.Sum(nil))
	return id
}

// configurePeer applies the peer configuration from a byte buffer that is
// cleared afterwards, so this package keeps no immutable string of the
// hex-encoded keys. Copies made while wireguard-go parses the buffer are out
// of its reach.
func configurePeer(dev *device.Device, endpoint netip.AddrPort, keys *peerKeys, persistentKeepalive int) error {
	buf := make([]byte, 0, 512)
	defer func() { clear(buf[:cap(buf)]) }()
	buf = append(buf, "private_key="...)
	buf = hex.AppendEncode(buf, keys.private[:])
	buf = append(buf, "\npublic_key="...)
	buf = hex.AppendEncode(buf, keys.public[:])
	buf = append(buf, "\nendpoint="...)
	buf = endpoint.AppendTo(buf)
	if keys.hasPSK {
		buf = append(buf, "\npreshared_key="...)
		buf = hex.AppendEncode(buf, keys.preshared[:])
	}
	buf = append(buf, "\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval="...)
	buf = strconv.AppendInt(buf, int64(persistentKeepalive), 10)
	buf = append(buf, '\n')
	if err := dev.IpcSetOperation(bytes.NewReader(buf)); err != nil {
		return err
	}
	simKeepPeer(dev.LookupPeer(keys.public)) // a no-op outside the sim build (tunnel_sim.go)
	return nil
}

func waitForHandshake(ctx context.Context, dev *device.Device) (*handshakeWatch, error) {
	// 10 ms: the handshake often completes a few milliseconds after the carrier (with 握手合并 its response comes
	// with the relay's answer), and a coarser poll would add up to a whole interval to every connect. It runs only
	// until the first handshake.
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		handshake, err := lastHandshake(dev)
		if err != nil {
			return nil, errors.New("could not inspect WireGuard peer state")
		}
		if handshake != 0 {
			watch := &handshakeWatch{}
			watch.observe(time.Now(), handshake)
			return watch, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("WireGuard peer handshake: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

// lastHandshake returns the peer's latest handshake time in Unix nanoseconds,
// or zero if there has been none. The UAPI dump also contains the private
// key; handshakeScanner parses it in place and keeps only the timestamp.
func lastHandshake(dev *device.Device) (int64, error) {
	var scan handshakeScanner
	if err := dev.IpcGetOperation(&scan); err != nil {
		return 0, err
	}
	if scan.sec < 0 || scan.nsec < 0 || scan.sec > (1<<63-1)/int64(time.Second)-1 {
		return 0, errors.New("invalid WireGuard handshake time")
	}
	return scan.sec*int64(time.Second) + scan.nsec, nil
}

// handshakeScanner is an io.Writer that extracts the handshake time from a
// UAPI "get" dump without retaining any other part of it.
type handshakeScanner struct {
	sec, nsec int64
	// partial holds the start of a handshake line split across writes.
	// Lines with other names, including key lines, are never held.
	partial [64]byte
	n       int
}

const handshakePrefix = "last_handshake_time_"

func (s *handshakeScanner) Write(p []byte) (int, error) {
	written := len(p)
	for len(p) > 0 {
		end := bytes.IndexByte(p, '\n')
		if end < 0 {
			s.hold(p)
			break
		}
		line := p[:end]
		p = p[end+1:]
		if s.n > 0 {
			s.hold(line)
			if s.n > 0 {
				s.parse(s.partial[:s.n])
			}
			s.reset()
			continue
		}
		s.parse(line)
	}
	return written, nil
}

// hold keeps a trailing fragment only if, together with what is already
// held, it can still be a handshake line. The check runs before any copy.
func (s *handshakeScanner) hold(fragment []byte) {
	held := s.n + len(fragment)
	if held > len(s.partial) {
		s.reset()
		return
	}
	for i := range min(held, len(handshakePrefix)) {
		c := s.partial[i]
		if i >= s.n {
			c = fragment[i-s.n]
		}
		if c != handshakePrefix[i] {
			s.reset()
			return
		}
	}
	s.n += copy(s.partial[s.n:], fragment)
}

func (s *handshakeScanner) reset() {
	clear(s.partial[:])
	s.n = 0
}

func (s *handshakeScanner) parse(line []byte) {
	name, value, ok := bytes.Cut(line, []byte{'='})
	if !ok || !bytes.HasPrefix(name, []byte(handshakePrefix)) {
		return
	}
	number, err := strconv.ParseInt(string(value), 10, 64)
	if err != nil {
		number = -1
	}
	switch string(name[len(handshakePrefix):]) {
	case "sec":
		s.sec = number
	case "nsec":
		s.nsec = number
	}
}

// handshakeWatch tracks the age of the latest handshake on both clocks and
// uses the larger age. The monotonic age keeps a wall clock that is set back
// from hiding a stale session. The wall-clock age, which is what the server
// expires keys by, keeps device sleep from hiding one: Go's monotonic clock
// stops while an iPhone sleeps.
type handshakeWatch struct {
	reported int64     // Handshake time as reported, in Unix nanoseconds.
	at       time.Time // Local time of that handshake, with a monotonic reading.
}

func (w *handshakeWatch) observe(now time.Time, reported int64) {
	if reported == 0 || reported == w.reported {
		return
	}
	w.reported = reported
	age := max(now.Sub(time.Unix(0, reported)), 0) // Wall-clock age when first seen.
	w.at = now.Add(-age)
}

func (w *handshakeWatch) stale(now time.Time, limit time.Duration) bool {
	return w.reported == 0 || now.Sub(w.at) > limit || now.Round(0).Sub(time.Unix(0, w.reported)) > limit
}

func (h healthConfig) interval() time.Duration {
	spread := h.maxInterval - h.minInterval
	if spread <= 0 {
		return h.minInterval
	}
	// The modulo bias is below 2^-28 for spreads under a minute.
	return h.minInterval + time.Duration(randomUint64()%uint64(spread+1))
}

func randomUint64() uint64 {
	var random [8]byte
	_, _ = rand.Read(random[:]) // crypto/rand.Read never returns an error.
	return binary.LittleEndian.Uint64(random[:])
}

// monitor runs the health checks. A stale handshake closes the tunnel; a
// relay probe that is not answered makes the carrier manager confirm the
// stall and replace the carrier.
func (t *Tunnel) monitor(ctx context.Context, watch *handshakeWatch) {
	defer t.mgr.shutdown()
	defer t.device.Close()
	timer := time.NewTimer(t.health.interval())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.tun.done:
			return
		case <-timer.C:
		}
		// Idle keepers past their ramp (wg.EnableIdleKeepers, off by default): the probe waits for the single
		// keeper's next keepalive, at most cover.IdleKeeperMax away, and goes out in the same radio wake instead of
		// on a clock of its own. With the switch off alignedKeeper is nil and nothing changes.
		if fired := t.obf.alignedKeeper(); fired != nil {
			wait := time.NewTimer(cover.IdleKeeperMax + time.Second)
			select {
			case <-ctx.Done():
				wait.Stop()
				return
			case <-t.tun.done:
				wait.Stop()
				return
			case <-fired:
			case <-wait.C:
			}
			wait.Stop()
		}
		fatal, err := t.check(ctx, watch)
		if fatal {
			if ctx.Err() == nil {
				t.failure.Store(&err)
			}
			return
		}
		if err != nil && ctx.Err() == nil {
			post(t.mgr.checkCh)
		}
		timer.Reset(t.health.interval())
	}
}

// check verifies that the WireGuard peer still completes handshakes, since
// the relay can answer while WireGuard is down (fatal), and probes the relay.
func (t *Tunnel) check(ctx context.Context, watch *handshakeWatch) (fatal bool, err error) {
	handshake, err := lastHandshake(t.device)
	if err != nil {
		return true, err
	}
	now := time.Now()
	watch.observe(now, handshake)
	if watch.stale(now, t.health.staleAfter) {
		return true, errStaleHandshake
	}
	probeCtx, cancel := context.WithTimeout(ctx, t.health.timeout)
	defer cancel()
	return false, t.mgr.probe(probeCtx)
}

// udpKeepAliveInterval returns the keep-alive interval of the plain UDP
// carrier, or nil when keep-alives are disabled: half of udpKeepAlive, or a
// fresh U[3 s, 7 s] each round when the obfuscation is on.
func (t *Tunnel) udpKeepAliveInterval(level cover.Level) func() time.Duration {
	if t.health.udpKeepAlive <= 0 {
		return nil
	}
	if level >= cover.Balanced {
		return func() time.Duration {
			return 3*time.Second + time.Duration(randomUint64()%uint64(4*time.Second+1))
		}
	}
	half := t.health.udpKeepAlive / 2
	if half <= 0 {
		return nil
	}
	return func() time.Duration { return half }
}

// keepAlive sends a probe at each tick that ends a whole interval in which
// no envelope arrived from the relay and no health probe waited for its
// acknowledgment, so on a reachable relay an envelope arrives at most about
// two intervals after the previous one. Sending at most one probe per
// interval keeps well within the relay's limit of one probe a second per
// session. The acknowledgment matches no health probe and only counts as
// received.
func (t *Tunnel) keepAlive(ctx context.Context, interval func() time.Duration) {
	timer := time.NewTimer(interval())
	defer timer.Stop()
	last := t.mgr.envelopes.Load()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.tun.done:
			return
		case <-timer.C:
		}
		timer.Reset(interval())
		received := t.mgr.envelopes.Load()
		if received != last || t.mgr.probesPending() {
			last = received
			continue
		}
		// A failed send is left to the stall handling.
		t.mgr.sendProbe()
	}
}

// failed returns the error that closed the tunnel, if any.
func (t *Tunnel) failed() error {
	if err := t.failure.Load(); err != nil {
		return *err
	}
	return nil
}

func (t *Tunnel) WritePacket(packet []byte) error {
	if !validIPPacket(packet) || len(packet) > t.tun.mtu {
		return tunnel.ErrInvalidPacket
	}
	if t.mgr != nil && t.mgr.trm.route(packet) { // TCP-TERM: a terminated connection's packet (tcpterm.go); bare WireGuard has no manager
		return nil
	}
	if t.ackHold != nil { // 确认包整形 (Config.NoACKShape), before flowStart's padding
		return t.ackHold.Write(packet)
	}
	return t.tun.inject(t.flowStart.pad(packet, t.tun.mtu)) // flowstart.go
}

func (t *Tunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	// A packet already queued for the device goes first, even once the tunnel is done: the resets of flows the
	// tunnel ended on its way down are queued just before it closes.
	select {
	case packet := <-t.tun.egress:
		return packet, nil
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.tun.done:
		return nil, net.ErrClosed
	case packet := <-t.tun.egress:
		return packet, nil
	}
}

func (t *Tunnel) TryReadPacket() []byte {
	select {
	case <-t.tun.done:
		return nil
	default:
	}
	select {
	case packet := <-t.tun.egress:
		return packet
	default:
		return nil
	}
}

// Done is closed when the tunnel can no longer carry packets: on Close, a
// stale handshake, or when no carrier could be connected for the outage
// budget. A carrier that fails is replaced first.
func (t *Tunnel) Done() <-chan struct{} {
	return t.tun.done
}

// PacketsReceived counts the authenticated packets received from the relay
// on every carrier the tunnel used: envelopes, including acknowledgments of
// keep-alive probes on plain UDP, plus transport packets such as QUIC
// acknowledgments of keep-alive PINGs on HTTPS/3 and TCP segments. It never
// decreases, so a change shows that the relay was reachable in between.
func (t *Tunnel) PacketsReceived() uint64 {
	return t.mgr.received()
}

func (t *Tunnel) Close() error {
	if t.ackHold != nil {
		t.ackHold.Close()
	}
	t.mgr.trm.reset()
	t.cancel()
	t.device.Close()
	t.mgr.shutdown()
	return nil
}

// SetMode tells the tunnel the app's effective protection mode (TCP-TERM's gate): leaving ModeStandard stops
// splitting new TCP connections at once and resets the terminated ones; carriers connected from then on ask for
// trm only in ModeStandard.
func (t *Tunnel) SetMode(m Mode) {
	setFullPadMode(m) // DESIGN19 R17 (wg/fullpad.go)
	t.mgr.trm.setMode(m)
}

// NetworkChanged moves the carrier to the path iOS reported. It never
// blocks. It returns false when the tunnel has closed or failed, or when the
// path cannot reach the relay's address family; the caller then reconnects.
func (t *Tunnel) NetworkChanged(h netpath.Hint) bool {
	select {
	case <-t.tun.done:
		return false
	default:
	}
	return t.mgr.networkChanged(h)
}

// CheckConnection sends one probe in the background and replaces the
// carrier if nothing answers. It never blocks and returns false only when
// the tunnel has closed.
func (t *Tunnel) CheckConnection() bool {
	select {
	case <-t.tun.done:
		return false
	default:
	}
	post(t.mgr.checkCh)
	return true
}

// Carrier returns "https3", "tcp" or "udp", or "" while reconnecting.
func (t *Tunnel) Carrier() string {
	if t.mgr == nil {
		return ""
	}
	return t.mgr.carrier().String()
}

// RelayCoverLevel is the obfuscation level the relay granted on the current
// carrier.
func (t *Tunnel) RelayCoverLevel() cover.Level {
	if t.mgr == nil {
		return cover.Off
	}
	return t.mgr.relayCoverLevel()
}

// RelayGranted returns the WP-NEG positions the relay granted the current
// carrier: empty without one, on raw UDP and against a relay from before
// WP-NEG. It is always a subset of Config.Negotiate.
func (t *Tunnel) RelayGranted() cuventransport.NegSet {
	if t.mgr == nil {
		return 0
	}
	ac := t.mgr.current.Load()
	if ac == nil {
		return 0
	}
	if features := ac.conn.relayFeatures(); features.Present && features.X.Present {
		return features.X.Granted
	}
	return 0
}

// FlowStarted reports a new inner flow to the obfuscation; innerRTT is 0
// when unknown.
func (t *Tunnel) FlowStarted(innerRTT time.Duration) {
	t.obf.flowStarted(innerRTT)
}

// lookupNetIP resolves relay host names; tests replace it.
var lookupNetIP = net.DefaultResolver.LookupNetIP

func resolveEndpoints(ctx context.Context, endpoint string) ([]netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return nil, errors.New("Cuven relay endpoint must contain a host and port")
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 {
		return nil, errors.New("invalid Cuven relay port")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.AddrPort{netip.AddrPortFrom(addr.Unmap(), uint16(value))}, nil
	}
	addresses, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve Cuven relay: %w", err)
	}
	endpoints := make([]netip.AddrPort, 0, min(len(addresses), 3))
	for _, addr := range addresses {
		endpoints = append(endpoints, netip.AddrPortFrom(addr.Unmap(), uint16(value)))
		if len(endpoints) == cap(endpoints) {
			break
		}
	}
	return endpoints, nil
}

func decodeKey(encoded string) ([32]byte, error) {
	var key [32]byte
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.Strict().DecodeString(encoded)
	}
	if err != nil || len(decoded) != len(key) {
		clear(decoded)
		return key, errors.New("key must contain 32 bytes in Base64")
	}
	copy(key[:], decoded)
	clear(decoded)
	if key == [32]byte{} {
		return key, errors.New("key must not be all zeros")
	}
	return key, nil
}

// ReleasePacket returns a packet ReadPacket or TryReadPacket returned once the caller is done with it, so its buffer
// is reused (H4, hotpath.go). The caller must not read packet afterwards. Optional: a packet never released is
// collected as before.
func (t *Tunnel) ReleasePacket(packet []byte) { tunRelease(packet) }

// simKeepDevice is the sim build's hook on every new device (tunnel_sim.go); a no-op otherwise.
var simKeepDevice = func(*device.Device) {}

// simKeepPeer is the sim build's hook on every configured peer (tunnel_sim.go); a no-op otherwise.
var simKeepPeer = func(*device.Peer) {}
