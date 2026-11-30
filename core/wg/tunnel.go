// Package wg runs an in-memory WireGuard device over the Cuven UDP relay.
package wg

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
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
	Endpoint      string
	PrivateKey    string
	PeerPublicKey string
	PresharedKey  string
	TransportKey  string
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
	// smaller of quicIdle and the relay's value, which cuven-wg-relay sets
	// to its -idle-timeout (60 s by default) but at least 15 s, so the
	// effective timeout is normally 30 s. An idle connection sends a PING
	// quicKeepAlive after the last packet it received (at most half the
	// effective timeout). The tunnel closes as soon as the carrier does.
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
}

var defaultHealth = healthConfig{
	minInterval:   15 * time.Second,
	maxInterval:   35 * time.Second,
	timeout:       8 * time.Second,
	staleAfter:    200 * time.Second,
	quicIdle:      30 * time.Second,
	quicKeepAlive: 10 * time.Second,
	udpKeepAlive:  10 * time.Second,
}

type Tunnel struct {
	device *device.Device
	tun    *memoryTUN
	bind   *relayBind
	// relay is the carrier session opened at startup. The bind cannot
	// dial again, so it stays the same for the tunnel's lifetime.
	relay  *relaySession
	cancel context.CancelFunc
	health healthConfig
	// failure records why the health monitor closed the tunnel.
	failure atomic.Pointer[error]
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
// tunnel closes when ctx is canceled, Close is called, a health check fails,
// or the relay carrier closes, for example when the HTTPS/3 connection
// received nothing for its idle timeout.
func Open(ctx context.Context, cfg Config, mtu int) (*Tunnel, error) {
	return open(ctx, cfg, mtu, defaultHealth)
}

func open(ctx context.Context, cfg Config, mtu int, health healthConfig) (*Tunnel, error) {
	if mtu < 1280 || mtu > wireGuardMTU {
		return nil, fmt.Errorf("Cuven tunnel MTU must be between 1280 and %d", wireGuardMTU)
	}
	if len(cfg.CertificatePin) != 0 {
		if !cfg.HTTPS3 {
			return nil, errors.New("a certificate pin requires Cuven HTTPS/3")
		}
		if len(cfg.CertificatePin) != sha256.Size {
			return nil, errors.New("certificate pin must be a 32-byte SHA-256 digest")
		}
	}

	var keys peerKeys
	defer keys.clear()
	var err error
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
	defer clear(sharedKey[:])
	if cfg.PresharedKey != "" {
		if keys.preshared, err = decodeKey(cfg.PresharedKey); err != nil {
			return nil, errors.New("invalid WireGuard preshared key")
		}
		keys.hasPSK = true
	}
	var codec *cuventransport.Codec
	if !cfg.HTTPS3 {
		codec, err = cuventransport.NewCodecVersion(sharedKey[:], cuventransport.Version3)
		if err != nil {
			return nil, err
		}
		codec = codec.WithSizePolicy(cfg.SizePolicy)
	}

	starting, stopStart := context.WithTimeout(ctx, startupTimeout)
	defer stopStart()
	endpoints, err := resolveEndpoints(starting, cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	var connectionError error
	for _, endpoint := range endpoints {
		dial := func(port uint16) (*relaySession, error) {
			if !cfg.HTTPS3 {
				carrier, err := dialUDPRelay(endpoint, port)
				if err != nil {
					return nil, err
				}
				return &relaySession{relayCarrier: carrier, codec: codec}, nil
			}
			dialCtx, stopDial := context.WithTimeout(starting, relayTimeout+time.Second)
			defer stopDial()
			return dialHTTPS3Relay(dialCtx, endpoint, port, https3Options{
				authority:   cfg.Endpoint,
				serverName:  cfg.ServerName,
				roots:       cfg.RootCAs,
				pin:         cfg.CertificatePin,
				relayKey:    sharedKey[:],
				policy:      cfg.SizePolicy,
				idleTimeout: health.quicIdle,
				keepAlive:   health.quicKeepAlive,
			})
		}
		t, usable, err := openEndpoint(starting, ctx, endpoint, dial, mtu, &keys, health)
		if err == nil {
			return t, nil
		}
		if usable || starting.Err() != nil {
			return nil, err
		}
		connectionError = err
	}
	if connectionError == nil {
		connectionError = errors.New("Cuven relay did not resolve to a usable address")
	}
	return nil, connectionError
}

func openEndpoint(starting, lifetime context.Context, endpoint netip.AddrPort, dial relayDial, mtu int, keys *peerKeys, health healthConfig) (*Tunnel, bool, error) {
	tun := newMemoryTUN(mtu)
	bind := newRelayBind(endpoint, dial)
	dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	applied := false
	defer func() {
		if !applied {
			dev.Close()
		}
	}()
	if err := configurePeer(dev, endpoint, keys); err != nil {
		return nil, true, errors.New("could not configure WireGuard peer")
	}
	if err := dev.Up(); err != nil {
		return nil, false, err
	}

	probeCtx, stopProbe := context.WithTimeout(starting, relayTimeout)
	err := bind.probe(probeCtx)
	stopProbe()
	if err != nil {
		return nil, false, err
	}
	watch, err := waitForHandshake(starting, dev)
	if err != nil {
		return nil, true, err
	}
	relay := bind.session()
	if relay == nil {
		return nil, false, errRelayClosed
	}

	ctx, cancel := context.WithCancel(lifetime)
	t := &Tunnel{device: dev, tun: tun, bind: bind, relay: relay, cancel: cancel, health: health}
	applied = true
	go t.monitor(ctx, watch)
	// QUIC keep-alives already make the HTTPS/3 relay answer.
	if _, plain := relay.relayCarrier.(*udpCarrier); plain && health.udpKeepAlive/2 > 0 {
		go t.keepAlive(ctx, health.udpKeepAlive/2)
	}
	return t, true, nil
}

// configurePeer applies the peer configuration from a byte buffer that is
// cleared afterwards, so this package keeps no immutable string of the
// hex-encoded keys. Copies made while wireguard-go parses the buffer are out
// of its reach.
func configurePeer(dev *device.Device, endpoint netip.AddrPort, keys *peerKeys) error {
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
	buf = append(buf, "\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n"...)
	return dev.IpcSetOperation(bytes.NewReader(buf))
}

func waitForHandshake(ctx context.Context, dev *device.Device) (*handshakeWatch, error) {
	tick := time.NewTicker(100 * time.Millisecond)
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
	var random [8]byte
	_, _ = rand.Read(random[:]) // crypto/rand.Read never returns an error.
	// The modulo bias is below 2^-28 for spreads under a minute.
	return h.minInterval + time.Duration(binary.LittleEndian.Uint64(random[:])%uint64(spread+1))
}

func (t *Tunnel) monitor(ctx context.Context, watch *handshakeWatch) {
	defer t.device.Close()
	timer := time.NewTimer(t.health.interval())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.tun.done:
			return
		case <-t.relay.done():
			// WireGuard stops receiving when the carrier closes but keeps
			// the device up, so close it now rather than at the next check.
			if ctx.Err() == nil {
				err := errRelayClosed
				t.failure.Store(&err)
			}
			return
		case <-timer.C:
		}
		if err := t.check(ctx, watch); err != nil {
			if ctx.Err() == nil {
				t.failure.Store(&err)
			}
			return
		}
		timer.Reset(t.health.interval())
	}
}

// check probes the relay and verifies that the WireGuard peer still
// completes handshakes, since the relay can answer while WireGuard is down.
func (t *Tunnel) check(ctx context.Context, watch *handshakeWatch) error {
	handshake, err := lastHandshake(t.device)
	if err != nil {
		return err
	}
	now := time.Now()
	watch.observe(now, handshake)
	if watch.stale(now, t.health.staleAfter) {
		return errStaleHandshake
	}
	probeCtx, cancel := context.WithTimeout(ctx, t.health.timeout)
	defer cancel()
	return t.bind.probe(probeCtx)
}

// keepAlive sends a probe at each tick of interval that ends a whole
// interval in which no envelope arrived from the relay and no health probe
// waited for its acknowledgment, so on a reachable relay an envelope arrives
// at most about two intervals after the previous one. Sending at most one
// probe per interval keeps well within the relay's limit of one probe a
// second per session. The acknowledgment matches no health probe and only
// counts as received.
func (t *Tunnel) keepAlive(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	last := t.bind.received.Load()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.tun.done:
			return
		case <-t.relay.done():
			return
		case <-ticker.C:
		}
		received := t.bind.received.Load()
		if received != last || t.bind.waiter.Load() != nil {
			last = received
			continue
		}
		var token [cuventransport.TokenSize]byte
		_, _ = rand.Read(token[:]) // crypto/rand.Read never returns an error.
		// A failed send is left to the health checks, which close the
		// tunnel if the relay stays unreachable.
		_ = t.bind.send(cuventransport.Probe, token[:])
	}
}

// failed returns the health check error that closed the tunnel, if any.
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
	return t.tun.inject(packet)
}

func (t *Tunnel) ReadPacket(ctx context.Context) ([]byte, error) {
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

// Done is closed when the tunnel can no longer carry packets.
func (t *Tunnel) Done() <-chan struct{} {
	return t.tun.done
}

// PacketsReceived counts the authenticated packets received from the relay:
// envelopes on either carrier, including acknowledgments of keep-alive
// probes on plain UDP, plus QUIC packets such as acknowledgments of
// keep-alive PINGs on HTTPS/3. It never decreases, so a change shows that
// the relay was reachable in between.
func (t *Tunnel) PacketsReceived() uint64 {
	return t.bind.received.Load() + t.relay.packetsReceived()
}

func (t *Tunnel) Close() error {
	t.cancel()
	t.device.Close()
	return nil
}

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
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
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
