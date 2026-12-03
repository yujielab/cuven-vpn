package enrollclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The time limits of §5.6.
const (
	// overallTimeout bounds one Enroll call, retries included.
	overallTimeout = 30 * time.Second
	// dialTimeout bounds each connection attempt, QUIC and TCP alike.
	dialTimeout = 6 * time.Second
	// helloTimeout bounds the hello request.
	helloTimeout = 5 * time.Second
	// enrollTimeout bounds the enroll request.
	enrollTimeout = 15 * time.Second
)

// quicHandshakeIdle is the carrier's QUIC handshake idle timeout (§5.1).
const quicHandshakeIdle = 3 * time.Second

// errPinMismatch is the pin check's error; it names no digest.
var errPinMismatch = errors.New("enrollclient: relay certificate does not match the pin")

// roots replaces the system roots in tests.
var roots *x509.CertPool

// conn is one connection to the relay: HTTP/3 or HTTP/2 over TLS 1.3.
type conn interface {
	// session returns the exporter view of the connection's TLS session.
	session() cuventransport.TLSSession
	roundTrip(req *http.Request) (*http.Response, error)
	// close closes the connection with H3_NO_ERROR or the TCP close.
	close()
}

// target is where and how to connect.
type target struct {
	addr       netip.AddrPort
	serverName string // The SNI, or the IP literal, which sends none.
	authority  string // JoinHostPort(sni or IP, port).
	pin        []byte
}

func newTarget(p Params) target {
	addr := netip.AddrPortFrom(p.Host.Unmap(), p.Port)
	serverName := p.ServerName
	if serverName == "" {
		serverName = addr.Addr().String()
	}
	return target{
		addr:       addr,
		serverName: serverName,
		authority:  net.JoinHostPort(serverName, strconv.Itoa(int(p.Port))),
		pin:        p.Pin,
	}
}

// dial opens a connection: QUIC first, then, unless transport forbids it,
// TCP with Chrome's TLS handshake and HTTP/2 (§5.1). A pin mismatch ends it
// at once. Errors are *cuvenenroll.Error.
func dial(ctx context.Context, t target, transport Transport) (conn, error) {
	var err error
	if transport != TransportTCP {
		var c conn
		c, err = dialQUIC(ctx, t)
		if err == nil {
			return c, nil
		}
		if transport == TransportQUIC || codeOf(err) == cuvenenroll.ErrPinMismatch || ctx.Err() != nil {
			return nil, err
		}
	}
	return dialTCP(ctx, t)
}

// pinCheck returns a VerifyConnection callback that accepts only a leaf
// certificate whose SHA-256 digest equals pin, in constant time. It also
// runs on resumed sessions.
func pinCheck(pin []byte) func(tls.ConnectionState) error {
	pin = bytes.Clone(pin)
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errPinMismatch
		}
		digest := sha256.Sum256(state.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
			return errPinMismatch
		}
		return nil
	}
}

// h3Conn is an HTTP/3 connection.
type h3Conn struct {
	transport *quic.Transport
	socket    *net.UDPConn
	qc        *quic.Conn
	client    *http3.ClientConn
}

func dialQUIC(ctx context.Context, t target) (conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	config := &tls.Config{
		ServerName: t.serverName,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
	}
	if len(t.pin) != 0 {
		// The pin alone authenticates the relay, so a self-signed
		// certificate on a bare IP address works; the handshake signature
		// is still checked against the leaf's key.
		config.RootCAs = nil
		config.InsecureSkipVerify = true
		config.VerifyConnection = pinCheck(t.pin)
	}
	socket, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, &cuvenenroll.Error{Code: cuvenenroll.ErrNetwork}
	}
	// DESIGN14 P2: the QUIC persona, when on, all or nothing (never a stock
	// QUIC fallback; enrollment then goes over TCP).
	quicConfig, scid, err := chrometls.ActiveQUICConfig(&quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: quicHandshakeIdle,
	}, t.pin, chrometls.QUICOptions{RootCAs: roots, PinError: errPinMismatch})
	if err != nil {
		socket.Close()
		return nil, &cuvenenroll.Error{Code: cuvenenroll.ErrNetwork}
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: scid}
	qc, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(t.addr), config, quicConfig)
	if err != nil {
		transport.Close()
		socket.Close()
		return nil, dialError(ctx, err)
	}
	c := &h3Conn{transport: transport, socket: socket, qc: qc}
	c.client = (&http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}).NewClientConn(qc)
	return c, nil
}

func (c *h3Conn) session() cuventransport.TLSSession {
	return cuventransport.TLSSessionFromQUIC(c.qc.ConnectionState())
}

func (c *h3Conn) roundTrip(req *http.Request) (*http.Response, error) { return c.client.RoundTrip(req) }

func (c *h3Conn) close() {
	_ = c.qc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	c.transport.Close()
	c.socket.Close()
}

// h2Conn is an HTTP/2 connection over Chrome's TLS handshake.
type h2Conn struct {
	tls    *utls.UConn
	client *http2.ClientConn
}

func dialTCP(ctx context.Context, t target) (conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", t.addr.String())
	if err != nil {
		return nil, dialError(ctx, err)
	}
	uconn, err := chrometls.Client(ctx, raw, chrometls.Options{ServerName: t.serverName, RootCAs: roots, Pin: t.pin})
	if err != nil {
		// chrometls closed raw. Its errors name the stage only and are not
		// exported, so the pin failure is told by its text.
		if strings.Contains(err.Error(), "does not match the pin") {
			return nil, &cuvenenroll.Error{Code: cuvenenroll.ErrPinMismatch}
		}
		if ctx.Err() != nil {
			return nil, dialError(ctx, ctx.Err())
		}
		return nil, &cuvenenroll.Error{Code: cuvenenroll.ErrTLS}
	}
	client, err := chrometls.NewHTTP2ClientConn(uconn)
	if err != nil {
		uconn.Close()
		return nil, &cuvenenroll.Error{Code: cuvenenroll.ErrNetwork}
	}
	return &h2Conn{tls: uconn, client: client}, nil
}

func (c *h2Conn) session() cuventransport.TLSSession { return chrometls.Session(c.tls) }

func (c *h2Conn) roundTrip(req *http.Request) (*http.Response, error) { return c.client.RoundTrip(req) }

func (c *h2Conn) close() {
	_ = c.client.Close()
	_ = c.tls.Close()
}

// dialError maps a connection failure: a pin mismatch, another TLS failure,
// a timeout or a network error.
func dialError(ctx context.Context, err error) error {
	var certificate *tls.CertificateVerificationError
	var transport *quic.TransportError
	var handshake *quic.HandshakeTimeoutError
	var idle *quic.IdleTimeoutError
	switch {
	case errors.Is(err, errPinMismatch):
		return &cuvenenroll.Error{Code: cuvenenroll.ErrPinMismatch}
	case errors.As(err, &certificate):
		return &cuvenenroll.Error{Code: cuvenenroll.ErrTLS}
	case errors.As(err, &transport) && transport.ErrorCode.IsCryptoError():
		return &cuvenenroll.Error{Code: cuvenenroll.ErrTLS}
	case errors.As(err, &handshake), errors.As(err, &idle), errors.Is(err, context.DeadlineExceeded), ctx.Err() != nil:
		return &cuvenenroll.Error{Code: cuvenenroll.ErrTimeout}
	}
	// Refused, unreachable or reset.
	return &cuvenenroll.Error{Code: cuvenenroll.ErrNetwork}
}

// codeOf returns the code of an enrollment error, or "".
func codeOf(err error) cuvenenroll.ErrorCode {
	var enrollErr *cuvenenroll.Error
	if errors.As(err, &enrollErr) {
		return enrollErr.Code
	}
	return ""
}
