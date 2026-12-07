package speedtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/chacha20"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Carrier is the protocol a test runs over. Both reach the same relay
// through the same tunnel; they differ only in the protocol inside it.
type Carrier string

const (
	// CarrierHTTPS3 is HTTP/3 on the relay's UDP port.
	CarrierHTTPS3 Carrier = "https3"
	// CarrierTCP is HTTP/2 on the relay's TCP carrier port, with Chrome's
	// TLS handshake.
	CarrierTCP Carrier = "tcp"
)

// Params are the inputs of one test.
type Params struct {
	// Endpoint is the relay's "host:port", as the profile stores it; the
	// host is an IP address or a DNS name.
	Endpoint string
	// ServerName is the TLS server name; "" uses the endpoint's host (an IP
	// address sends none).
	ServerName string
	// Pin is the SHA-256 of the relay's leaf certificate, or nil. With a
	// pin, it alone authenticates the relay; without one the certificate
	// must be valid for ServerName.
	Pin []byte
	// RelayKey is the relay key (32 bytes); it selects the routes and signs
	// the authorization. Start copies it.
	RelayKey []byte
	Carrier  Carrier
	// Limited applies the lower data caps of an expensive or constrained
	// path (Low Data Mode).
	Limited bool
}

// testRoots replaces the system roots in tests.
var testRoots *x509.CertPool

// The connection limits.
const (
	// quicHandshakeIdle bounds a QUIC handshake that receives nothing.
	quicHandshakeIdle = 3 * time.Second
	// quicIdleTimeout closes a connection that receives nothing.
	quicIdleTimeout = 30 * time.Second
	// quicPacketSize keeps QUIC packets inside the tunnel's 1280-byte MTU
	// with an IPv6 header: 1200 + 40 + 8 bytes.
	quicPacketSize = 1200
	// readChunk is the unit of reads.
	readChunk = 64 << 10
	// maxUploadAnswer bounds the upload answer read.
	maxUploadAnswer = 32
)

var (
	errInvalidEndpoint   = errors.New("speedtest: invalid endpoint")
	errInvalidServerName = errors.New("speedtest: invalid server name")
	errInvalidPin        = errors.New("speedtest: invalid pin")
	errInvalidKey        = errors.New("speedtest: invalid relay key")
	errInvalidCarrier    = errors.New("speedtest: invalid carrier")
	errPin               = errors.New("speedtest: relay certificate does not match the pin")
	errEnded             = errors.New("speedtest: the test has ended")
)

// ValidEndpoint reports whether endpoint is a relay's "host:port": a port
// from 1 to 65535 without leading zeros, and a host that is an IP address
// without a zone or a DNS name.
func ValidEndpoint(endpoint string) bool {
	_, _, err := splitEndpoint(endpoint)
	return err == nil
}

// splitEndpoint returns the host and port of a valid endpoint.
func splitEndpoint(endpoint string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return "", 0, errInvalidEndpoint
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 || port[0] == '0' {
		return "", 0, errInvalidEndpoint
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", 0, errInvalidEndpoint
		}
		return host, uint16(value), nil
	}
	if !cuvenpayload.ValidServerName(strings.ToLower(host)) {
		return "", 0, errInvalidEndpoint
	}
	return host, uint16(value), nil
}

// validate checks p.
func (p Params) validate() error {
	if _, _, err := splitEndpoint(p.Endpoint); err != nil {
		return err
	}
	if p.ServerName != "" && !cuvenpayload.ValidServerName(p.ServerName) {
		return errInvalidServerName
	}
	if len(p.Pin) != 0 && len(p.Pin) != sha256.Size {
		return errInvalidPin
	}
	if len(p.RelayKey) != cuventransport.KeySize || bytes.Equal(p.RelayKey, make([]byte, cuventransport.KeySize)) {
		return errInvalidKey
	}
	if p.Carrier != CarrierHTTPS3 && p.Carrier != CarrierTCP {
		return errInvalidCarrier
	}
	return nil
}

// relayDialer opens connections to one relay for one test. It holds a copy
// of the relay key until clear.
type relayDialer struct {
	host       string
	port       uint16
	serverName string
	authority  string
	pin        []byte
	carrier    Carrier
	prefix     string // SpeedPathForKey.

	mu       sync.Mutex
	key      []byte // Nil once cleared.
	resolved netip.AddrPort
}

// newRelayDialer returns the dialer of valid params.
func newRelayDialer(p Params) *relayDialer {
	host, port, _ := splitEndpoint(p.Endpoint)
	serverName := p.ServerName
	if serverName == "" {
		serverName = host
	}
	d := &relayDialer{
		host: host, port: port, serverName: serverName, authority: p.Endpoint,
		pin: bytes.Clone(p.Pin), carrier: p.Carrier, prefix: cuventransport.SpeedPathForKey(p.RelayKey),
		key: bytes.Clone(p.RelayKey),
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		d.resolved = netip.AddrPortFrom(addr.Unmap(), port)
	}
	return d
}

// clear clears the relay key; later dials fail.
func (d *relayDialer) clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.key)
	d.key = nil
}

// address returns the relay's address, resolving a DNS name once.
func (d *relayDialer) address(ctx context.Context) (netip.AddrPort, error) {
	d.mu.Lock()
	resolved := d.resolved
	d.mu.Unlock()
	if resolved.IsValid() {
		return resolved, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", d.host)
	if err != nil || len(addresses) == 0 {
		return netip.AddrPort{}, &Error{Code: ErrUnreachable}
	}
	resolved = netip.AddrPortFrom(addresses[0].Unmap(), d.port)
	d.mu.Lock()
	d.resolved = resolved
	d.mu.Unlock()
	return resolved, nil
}

// dial opens one connection over the test's carrier and authorizes it.
func (d *relayDialer) dial(ctx context.Context) (Client, error) {
	d.mu.Lock()
	key := bytes.Clone(d.key)
	d.mu.Unlock()
	if key == nil {
		return nil, errEnded
	}
	defer clear(key)
	addr, err := d.address(ctx)
	if err != nil {
		return nil, err
	}
	var conn *relayConn
	if d.carrier == CarrierTCP {
		conn, err = d.dialTCP(ctx, addr)
	} else {
		conn, err = d.dialQUIC(ctx, addr)
	}
	if err != nil {
		return nil, err
	}
	if d.carrier == CarrierTCP {
		conn.authorization, err = cuventransport.HTTPS2Authorization(key, conn.session())
	} else {
		conn.authorization, err = cuventransport.HTTPS3AuthorizationSession(key, conn.session())
	}
	if err != nil {
		conn.Close()
		return nil, &Error{Code: ErrTLS}
	}
	return conn, nil
}

// pinCheck accepts only a leaf certificate whose SHA-256 digest is pin, in
// constant time; it also runs on resumed sessions.
func pinCheck(pin []byte) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errPin
		}
		digest := sha256.Sum256(state.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
			return errPin
		}
		return nil
	}
}

func (d *relayDialer) dialQUIC(ctx context.Context, addr netip.AddrPort) (*relayConn, error) {
	config := &tls.Config{
		ServerName: d.serverName,
		RootCAs:    testRoots,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
	}
	if len(d.pin) != 0 {
		// The pin alone authenticates the relay, so a self-signed
		// certificate on a bare IP address works; the handshake signature
		// is still checked against the leaf's key.
		config.RootCAs = nil
		config.InsecureSkipVerify = true
		config.VerifyConnection = pinCheck(d.pin)
	}
	// An unbound socket: in the app, while the VPN is up, it follows the
	// tunnel.
	socket, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, &Error{Code: ErrUnreachable}
	}
	// DESIGN14 P2 / ROADMAP16 decision 26: the QUIC persona, when on, all or
	// nothing. Its Initial size is capped at quicPacketSize so the test still
	// fits the tunnel's MTU (a stated residual of the direct path).
	quicConfig, scid, err := chrometls.ActiveQUICConfig(&quic.Config{
		HandshakeIdleTimeout: quicHandshakeIdle,
		MaxIdleTimeout:       quicIdleTimeout,
		InitialPacketSize:    quicPacketSize,
	}, d.pin, chrometls.QUICOptions{RootCAs: testRoots, PinError: errPin})
	if err != nil {
		socket.Close()
		return nil, &Error{Code: ErrTLS}
	}
	quicConfig.InitialPacketSize = quicPacketSize
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: scid}
	qc, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(addr), config, quicConfig)
	if err != nil {
		transport.Close()
		socket.Close()
		return nil, dialError(err)
	}
	client := (&http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}).NewClientConn(qc)
	return &relayConn{
		rt: client, authority: d.authority, prefix: d.prefix,
		session: func() cuventransport.TLSSession { return cuventransport.TLSSessionFromQUIC(qc.ConnectionState()) },
		close: func() {
			_ = qc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
			transport.Close()
			socket.Close()
		},
	}, nil
}

func (d *relayDialer) dialTCP(ctx context.Context, addr netip.AddrPort) (*relayConn, error) {
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, &Error{Code: ErrUnreachable}
	}
	uconn, err := chrometls.Client(ctx, raw, chrometls.Options{ServerName: d.serverName, RootCAs: testRoots, Pin: d.pin})
	if err != nil {
		// chrometls closed raw. Its errors name the stage only, so the pin
		// failure is told by its text.
		switch {
		case strings.Contains(err.Error(), "does not match the pin"):
			return nil, &Error{Code: ErrPinMismatch}
		case ctx.Err() != nil:
			return nil, &Error{Code: ErrUnreachable}
		}
		return nil, &Error{Code: ErrTLS}
	}
	// The speed test's own window must not limit what it measures (lead's decision on R3's finding).
	client, err := chrometls.NewHTTP2ClientConnWindow(uconn, cuventransport.SpeedTestTCPWindow)
	if err != nil {
		uconn.Close()
		return nil, &Error{Code: ErrUnreachable}
	}
	return &relayConn{
		rt: client, authority: d.authority, prefix: d.prefix,
		session: func() cuventransport.TLSSession { return chrometls.Session(uconn) },
		close: func() {
			_ = client.Close()
			_ = uconn.Close()
		},
	}, nil
}

// dialError maps a QUIC connection failure.
func dialError(err error) error {
	var certificate *tls.CertificateVerificationError
	var transport *quic.TransportError
	switch {
	case errors.Is(err, errPin):
		return &Error{Code: ErrPinMismatch}
	case errors.As(err, &certificate), errors.As(err, &transport) && transport.ErrorCode.IsCryptoError():
		return &Error{Code: ErrTLS}
	}
	// Refused, unreachable, reset or timed out.
	return &Error{Code: ErrUnreachable}
}

// relayConn is one authorized connection to the relay's speed test routes.
type relayConn struct {
	rt            http.RoundTripper
	authority     string
	prefix        string
	authorization string
	// session is the connection's TLS session (HTTP/3 or HTTP/2).
	session func() cuventransport.TLSSession
	close   func()
	closed  sync.Once
}

var _ Client = (*relayConn)(nil)

func (c *relayConn) Close() { c.closed.Do(c.close) }

// request returns a request for route with the authorization and without a
// User-Agent or any other header.
func (c *relayConn) request(ctx context.Context, method, route, query string, body io.Reader, length int64) *http.Request {
	request := &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "https", Host: c.authority, Path: c.prefix + route, RawQuery: query},
		Header: http.Header{"Authorization": {c.authorization}, "User-Agent": {""}},
		Host:   c.authority,
	}
	if body != nil {
		request.Body = io.NopCloser(body)
		request.ContentLength = length
	}
	return request.WithContext(ctx)
}

func (c *relayConn) Ping(ctx context.Context) (float64, error) {
	request := c.request(ctx, http.MethodGet, cuventransport.SpeedPingRoute, "", nil, 0)
	start := time.Now()
	response, err := c.rt.RoundTrip(request)
	rtt := time.Since(start)
	if err != nil {
		return 0, requestError(ctx, err)
	}
	defer drain(response.Body)
	if err := answerError(response); err != nil {
		return 0, err
	}
	ms, ok := LatencyMs(rtt, response.Header.Get("Server-Timing"))
	if response.StatusCode != http.StatusNoContent || !ok {
		return 0, &Error{Code: ErrProtocol}
	}
	return ms, nil
}

func (c *relayConn) Download(ctx context.Context, n int64, count func(int64)) error {
	if n < 0 || n == math.MaxInt64 { // left+1 below must not overflow
		return &Error{Code: ErrProtocol}
	}
	request := c.request(ctx, http.MethodGet, cuventransport.SpeedDownRoute, "bytes="+strconv.FormatInt(n, 10), nil, 0)
	response, err := c.rt.RoundTrip(request)
	if err != nil {
		return requestError(ctx, err)
	}
	defer response.Body.Close()
	if err := answerError(response); err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return &Error{Code: ErrProtocol}
	}
	// The relay sends exactly n bytes. Each read asks for at most one byte
	// more than is left, so a relay that sends more is stopped at its first
	// extra byte, and count never sees more than n in all.
	buffer := make([]byte, readChunk)
	left := n
	for {
		read, err := response.Body.Read(buffer[:min(int64(len(buffer)), left+1)])
		if int64(read) > left {
			if left > 0 {
				count(left)
			}
			return &Error{Code: ErrProtocol}
		}
		if read > 0 {
			left -= int64(read)
			count(int64(read))
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return requestError(ctx, err)
		}
	}
	if left != 0 {
		return &Error{Code: ErrProtocol}
	}
	return nil
}

func (c *relayConn) Upload(ctx context.Context, n int64, count func(int64)) error {
	body, err := newKeystreamReader(n, count)
	if err != nil {
		return &Error{Code: ErrProtocol}
	}
	request := c.request(ctx, http.MethodPost, cuventransport.SpeedUpRoute, "", body, n)
	response, err := c.rt.RoundTrip(request)
	if err != nil {
		return requestError(ctx, err)
	}
	defer drain(response.Body)
	if err := answerError(response); err != nil {
		return err
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxUploadAnswer))
	if err != nil {
		return requestError(ctx, err)
	}
	if response.StatusCode != http.StatusOK || string(answer) != strconv.FormatInt(n, 10) {
		return &Error{Code: ErrProtocol}
	}
	return nil
}

// answerError returns the error an answer stands for, or nil for 200 and
// 204. An answer without the relay's speed feature is the decoy of a relay
// that does not serve the routes.
func answerError(response *http.Response) error {
	if !cuventransport.ParseRelayFeatures(response.Header.Get(cuventransport.RelayHeader)).Speed {
		return &Error{Code: ErrUnsupported}
	}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusServiceUnavailable:
		return &Error{Code: ErrBusy}
	case http.StatusTooManyRequests:
		return &Error{Code: ErrBudget, RetryAfter: retryAfter(response.Header.Get("Retry-After"))}
	case http.StatusRequestEntityTooLarge:
		return errSizeRefused
	}
	return &Error{Code: ErrProtocol}
}

// requestError maps the failure of a request: a cancellation stays one, and
// anything else, its timeout included, is unreachable.
func requestError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	return &Error{Code: ErrUnreachable}
}

// retryAfter parses a Retry-After of whole seconds, or returns 0.
func retryAfter(value string) time.Duration {
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds < 0 || seconds > 86400 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// drain reads a little of what is left of a body, so the stream can end
// cleanly, and closes it.
func drain(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	body.Close()
}

// keystreamReader is an upload body: n bytes of a ChaCha20 keystream under
// a fresh random key, incompressible and cheap. count sees every part read.
type keystreamReader struct {
	cipher    *chacha20.Cipher
	remaining int64
	count     func(int64)
}

func newKeystreamReader(n int64, count func(int64)) (*keystreamReader, error) {
	var key [chacha20.KeySize]byte
	var nonce [chacha20.NonceSize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	defer clear(key[:])
	cipher, err := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
	if err != nil {
		return nil, err
	}
	return &keystreamReader{cipher: cipher, remaining: n, count: count}, nil
}

func (r *keystreamReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	p = p[:min(int64(len(p)), r.remaining)]
	clear(p)
	r.cipher.XORKeyStream(p, p)
	r.remaining -= int64(len(p))
	r.count(int64(len(p)))
	return len(p), nil
}
