// Package hy2 implements the Hysteria 2 proxy protocol over standard QUIC.
package hy2

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

const (
	authURL         = "https://hysteria/auth"
	authStatusOK    = 233
	protocolError   = 0x101
	noError         = 0x100
	handshakeBudget = 15 * time.Second

	// DefaultMaxIdleTimeout closes a connection that received nothing for
	// this long, so a dead path is reported within about 30 s instead of
	// waiting for TCP or DNS timeouts. quic-go uses the smaller of this and
	// the server's advertised value. The official Hysteria client uses the
	// same idle timeout and keep-alive period.
	DefaultMaxIdleTimeout = 30 * time.Second
	// DefaultKeepAlivePeriod is how long an idle connection waits after the
	// last packet it received before it sends a PING, which the server
	// acknowledges.
	DefaultKeepAlivePeriod = 10 * time.Second
)

// Config separates the UDP endpoint from the TLS server identity. Without a
// pin the certificate must be valid for ServerName and chain to RootCAs, where
// nil selects the platform trust store. A zero receive rate asks for
// congestion control.
type Config struct {
	Address    string
	Auth       string
	ServerName string
	RootCAs    *x509.CertPool
	// CertificatePin, when set, is the SHA-256 digest of the DER encoding of
	// the server's leaf certificate and alone authenticates the server: the
	// leaf must match it, and neither the chain nor the host name is
	// checked, so RootCAs is ignored and a self-signed certificate works.
	CertificatePin        []byte
	ReceiveBytesPerSecond uint64
	RequirePostQuantum    bool
	// MaxIdleTimeout and KeepAlivePeriod control how quickly a dead path is
	// detected. Zero or negative values select DefaultMaxIdleTimeout and
	// DefaultKeepAlivePeriod.
	MaxIdleTimeout  time.Duration
	KeepAlivePeriod time.Duration
	// Hint is the physical path the socket binds to; the zero Hint follows
	// the default route.
	Hint netpath.Hint
	// SessionCache resumes TLS sessions and TokenStore keeps QUIC address
	// tokens across connections of one profile; nil keeps none. 0-RTT is
	// never used.
	SessionCache tls.ClientSessionCache // nil: none
	TokenStore   quic.TokenStore        // nil: none
	// Obfuscation replaces the fixed QUIC keep-alive with keeper datagrams
	// at random intervals at level 1 and 2 (Session only).
	Obfuscation cover.Level
}

var (
	errCertificatePin = errors.New("server certificate does not match the pinned SHA-256 fingerprint")
	// errAuthRejected is wrapped when the server answered the
	// authentication request with another status than 233.
	errAuthRejected = errors.New("Hysteria authentication rejected")
)

// Client owns one authenticated QUIC connection for all streams and sessions.
type Client struct {
	connection *quic.Conn
	path       *quicPath
	udpEnabled bool
	// onSend, when set, is told about every proxied write.
	onSend atomic.Pointer[func()]

	sessionsMu  sync.Mutex
	sessions    map[uint32]*UDPSession
	nextSession uint32
	queuedBytes atomic.Int64
}

// Dial establishes TLS and authenticates before admitting proxy traffic.
func Dial(ctx context.Context, config Config) (*Client, error) {
	return dial(ctx, config, false)
}

// dial is Dial; noKeepAlive turns quic-go's keep-alive off for a keeper.
func dial(ctx context.Context, config Config, noKeepAlive bool) (*Client, error) {
	if err := validateAddress(config.Address); err != nil {
		return nil, fmt.Errorf("server endpoint: %w", err)
	}
	if len(config.CertificatePin) != 0 && len(config.CertificatePin) != sha256.Size {
		return nil, errors.New("certificate pin must be a 32-byte SHA-256 digest")
	}
	if len(config.Auth) == 0 || len(config.Auth) > 4096 {
		return nil, errors.New("invalid Hysteria authentication credential length")
	}
	for i := range len(config.Auth) {
		if config.Auth[i] < 0x20 || config.Auth[i] == 0x7f {
			return nil, errors.New("Hysteria authentication contains an invalid header character")
		}
	}
	host, port, _ := net.SplitHostPort(config.Address)
	if config.ServerName == "" {
		config.ServerName = host
		if address, err := netip.ParseAddr(host); err == nil {
			config.ServerName = address.WithZone("").String()
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, handshakeBudget)
	defer cancel()
	tlsConfig := &tls.Config{
		ServerName:         config.ServerName,
		RootCAs:            config.RootCAs,
		NextProtos:         []string{http3.NextProtoH3},
		MinVersion:         tls.VersionTLS13,
		ClientSessionCache: config.SessionCache,
	}
	idleTimeout, keepAlive := config.MaxIdleTimeout, config.KeepAlivePeriod
	if idleTimeout <= 0 {
		idleTimeout = DefaultMaxIdleTimeout
	}
	if keepAlive <= 0 {
		keepAlive = DefaultKeepAlivePeriod
	}
	if noKeepAlive {
		keepAlive = 0
	}
	if config.RequirePostQuantum {
		tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if len(config.CertificatePin) != 0 {
		// The pin alone authenticates the server. crypto/tls still checks
		// the handshake signature against the leaf's key, and
		// VerifyConnection runs although chain and name checks are skipped.
		tlsConfig.RootCAs = nil
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = verifyCertificatePin(bytes.Clone(config.CertificatePin))
	}
	path, err := dialQUIC(dialCtx, host, port, config.Hint, tlsConfig, &quic.Config{
		EnableDatagrams:                true,
		MaxIncomingStreams:             -1,
		MaxIncomingUniStreams:          8,
		InitialStreamReceiveWindow:     256 << 10,
		MaxStreamReceiveWindow:         2 << 20,
		InitialConnectionReceiveWindow: 1 << 20,
		MaxConnectionReceiveWindow:     8 << 20,
		MaxIdleTimeout:                 idleTimeout,
		KeepAlivePeriod:                keepAlive,
		TokenStore:                     config.TokenStore,
	})
	if err != nil {
		return nil, fmt.Errorf("connect QUIC: %w", err)
	}
	connection := path.conn
	udpEnabled, err := authenticate(dialCtx, connection, config)
	if err != nil {
		_ = connection.CloseWithError(protocolError, "authentication failed")
		_ = path.close(protocolError)
		return nil, err
	}
	client := &Client{
		connection: connection,
		path:       path,
		udpEnabled: udpEnabled && connection.ConnectionState().SupportsDatagrams.Remote,
	}
	if client.udpEnabled {
		client.sessions = make(map[uint32]*UDPSession)
		go client.receiveDatagrams()
	}
	return client, nil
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

func authenticate(ctx context.Context, connection *quic.Conn, config Config) (bool, error) {
	// Bind the HTTP/3 request to the same connection as the raw streams and
	// DATAGRAM frames. HTTP Datagram framing is deliberately left disabled.
	//
	// The raw client connection leaves server-initiated streams to us. The
	// server's control stream is drained without being handed to the HTTP/3
	// layer, so its SETTINGS are never parsed. Otherwise a server that sends
	// SETTINGS_H3_DATAGRAM makes quic-go start its own ReceiveDatagram loop,
	// which would take Hysteria UDP datagrams away from receiveDatagrams.
	// Hysteria does not use HTTP/3 after authentication, so ignoring the
	// server's HTTP/3 control frames (including GOAWAY) loses nothing.
	go drainUniStreams(connection)
	transport := http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, nil)
	if err != nil {
		return false, err
	}
	request.Header.Set("Hysteria-Auth", config.Auth)
	request.Header.Set("Hysteria-CC-RX", strconv.FormatUint(config.ReceiveBytesPerSecond, 10))
	request.Header.Set("Hysteria-Padding", randomPadding(256, 2048))
	response, err := transport.NewRawClientConn(connection).RoundTrip(request)
	if err != nil {
		return false, fmt.Errorf("Hysteria authentication request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != authStatusOK {
		return false, fmt.Errorf("%w (HTTP %d)", errAuthRejected, response.StatusCode)
	}
	return response.Header.Get("Hysteria-UDP") == "true", nil
}

// drainUniStreams reads and discards every unidirectional stream the server
// opens, which keeps flow control moving without interpreting the data. The
// QUIC config admits few concurrent unidirectional streams, and every read
// ends when the connection closes.
func drainUniStreams(connection *quic.Conn) {
	for {
		stream, err := connection.AcceptUniStream(connection.Context())
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(io.Discard, stream) }()
	}
}

// OpenTCP opens a single proxy stream. The context covers stream establishment
// and the proxy response. The returned connection has its own deadlines.
func (c *Client) OpenTCP(ctx context.Context, address string) (net.Conn, error) {
	if err := validateAddress(address); err != nil {
		return nil, err
	}
	stream, err := c.connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	finished := make(chan struct{})
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = stream.SetDeadline(time.Now())
		close(finished)
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	if _, err = stream.Write(encodeTCPRequest(address)); err == nil {
		err = readTCPResponse(stream)
	}
	if !stopCancellation() {
		<-finished
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		stream.CancelWrite(0)
		stream.CancelRead(0)
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	return &tcpConnection{Stream: stream, client: c}, nil
}

// Done is closed when the QUIC connection can no longer proxy traffic,
// including when it received nothing for the idle timeout.
func (c *Client) Done() <-chan struct{} { return c.connection.Context().Done() }

// PacketsReceived counts the QUIC packets received from the server and
// decrypted, including acknowledgments of keep-alive PINGs. It never
// decreases, so a change shows that the server was reachable in between.
func (c *Client) PacketsReceived() uint64 {
	return c.connection.ConnectionStats().PacketsReceived
}

// UDPEnabled reports whether the server can relay datagrams on this connection.
func (c *Client) UDPEnabled() bool { return c.udpEnabled }

// Close tears down the connection and unblocks all streams and UDP sessions.
func (c *Client) Close() error {
	if c.path == nil {
		return c.connection.CloseWithError(noError, "")
	}
	return c.path.close(noError)
}

// sent reports a proxied write to the session's watchdog.
func (c *Client) sent() {
	if f := c.onSend.Load(); f != nil {
		(*f)()
	}
}

type tcpConnection struct {
	*quic.Stream
	client      *Client
	closeMu     sync.Mutex
	writeClosed bool
}

func (c *tcpConnection) Write(b []byte) (int, error) {
	c.client.sent()
	return c.Stream.Write(b)
}

func (c *tcpConnection) LocalAddr() net.Addr  { return c.client.connection.LocalAddr() }
func (c *tcpConnection) RemoteAddr() net.Addr { return c.client.connection.RemoteAddr() }

func (c *tcpConnection) CloseWrite() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.writeClosed {
		return nil
	}
	c.writeClosed = true
	return c.Stream.Close()
}

func (c *tcpConnection) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	c.Stream.CancelRead(0)
	if !c.writeClosed {
		c.writeClosed = true
		c.Stream.CancelWrite(0)
	}
	return nil
}

func validateAddress(address string) error {
	if len(address) == 0 || len(address) > maxAddressLength {
		return errors.New("invalid proxy address length")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return errors.New("address must include a host and port")
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 {
		return errors.New("invalid proxy port")
	}
	return nil
}

func randomPadding(minimum, maximum int) string {
	// Base64 gives header-safe random bytes. Use the first two random bytes to
	// vary the padding length while keeping the allocation close to the final size.
	var size [2]byte
	_, _ = rand.Read(size[:])
	length := minimum + (int(size[0])<<8|int(size[1]))%(maximum-minimum)
	buf := make([]byte, (length*3+3)/4)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)[:length]
}
