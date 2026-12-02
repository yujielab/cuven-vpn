// Package chrometls dials TLS 1.3 the way Chrome 133 does, with uTLS, and
// starts HTTP/2 on the result. Cuven's TCP carrier uses it; it holds nothing
// specific to the carrier, so other Cuven clients can reuse it.
package chrometls

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.org/x/net/http2"
)

// maxHeaderListSize is SETTINGS_MAX_HEADER_LIST_SIZE, as Chrome sends it.
const maxHeaderListSize = 262144

var (
	errNotTLS13       = errors.New("chrometls: server did not negotiate TLS 1.3")
	errNotHTTP2       = errors.New("chrometls: server did not negotiate HTTP/2")
	errCertificatePin = errors.New("chrometls: relay certificate does not match the pin")
	errSpec           = errors.New("chrometls: Chrome ClientHello is not available")
	errCertificate    = errors.New("chrometls: relay certificate is not trusted")
)

// Options configures one TLS connection.
type Options struct {
	ServerName   string                  // SNI; an IP literal sends none
	RootCAs      *x509.CertPool          // nil: system roots; ignored with Pin
	Pin          []byte                  // SHA-256 of the leaf DER; when set it alone authenticates
	SessionCache utls.ClientSessionCache // nil: no resumption
}

// Client runs a TLS 1.3 handshake on conn with Chrome 133's ClientHello and requires ALPN h2.
//
// On failure it closes conn and returns an error that names the stage only.
func Client(ctx context.Context, conn net.Conn, o Options) (*utls.UConn, error) {
	spec, err := chromeSpec()
	if err != nil {
		conn.Close()
		return nil, err
	}
	// uTLS mutates its configuration, so every connection gets its own.
	config := &utls.Config{
		ServerName:         o.ServerName,
		RootCAs:            o.RootCAs,
		ClientSessionCache: o.SessionCache,
		OmitEmptyPsk:       true,
	}
	if len(o.Pin) != 0 {
		// The pin alone authenticates the relay, so a self-signed
		// certificate on a bare IP address works. The handshake signature
		// is still checked against the leaf's key, and VerifyConnection
		// also runs on resumed sessions with the stored leaf.
		pin := append([]byte(nil), o.Pin...)
		config.RootCAs = nil
		config.InsecureSkipVerify = true
		config.VerifyConnection = func(state utls.ConnectionState) error {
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
	client := utls.UClient(conn, config, utls.HelloCustom)
	if err := client.ApplyPreset(spec); err != nil {
		client.Close()
		return nil, errSpec
	}
	if err := client.HandshakeContext(ctx); err != nil {
		client.Close()
		if errors.Is(err, errCertificatePin) {
			return nil, errCertificatePin
		}
		if _, ok := errors.AsType[*utls.CertificateVerificationError](err); ok {
			return nil, errCertificate
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, errors.New("chrometls: TLS handshake failed")
	}
	state := client.ConnectionState()
	if state.Version != utls.VersionTLS13 {
		client.Close()
		return nil, errNotTLS13
	}
	if state.NegotiatedProtocol != http2.NextProtoTLS {
		client.Close()
		return nil, errNotHTTP2
	}
	return client, nil
}

// chromeSpec returns Chrome 133's ClientHello with two changes that keep its
// bytes: renegotiation_info is the RenegotiateNever variant, which sends the
// same empty extension but keeps the TLS exporter available, and a
// pre_shared_key extension is appended so stored sessions resume. Chrome
// sends one only when it resumes; OmitEmptyPsk drops it otherwise. The
// extension order is shuffled on every call, as Chrome does.
func chromeSpec() (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return nil, errSpec
	}
	replaced := 0
	for i, extension := range spec.Extensions {
		if _, ok := extension.(*utls.RenegotiationInfoExtension); ok {
			spec.Extensions[i] = &utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever}
			replaced++
		}
	}
	if replaced != 1 {
		return nil, errSpec
	}
	spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})
	return &spec, nil
}

// Session returns what the Cuven exporters need.
func Session(c *utls.UConn) cuventransport.TLSSession {
	state := c.ConnectionState()
	return cuventransport.TLSSession{
		Version:              state.Version,
		NegotiatedProtocol:   state.NegotiatedProtocol,
		HandshakeComplete:    state.HandshakeComplete,
		ExportKeyingMaterial: state.ExportKeyingMaterial,
	}
}

// KeyExchange returns the negotiated group, or 0.
func KeyExchange(c *utls.UConn) tls.CurveID {
	if c == nil || c.HandshakeState.ServerHello == nil {
		return 0
	}
	return tls.CurveID(c.HandshakeState.ServerHello.ServerShare.Group)
}

// NewHTTP2ClientConn starts HTTP/2 on c: no compression, no idle PINGs,
// MaxHeaderListSize 262144, StrictMaxConcurrentStreams, and a receive window
// of cuventransport.TCPCarrierWindow per stream and per connection.
//
// It writes the connection preface, SETTINGS and WINDOW_UPDATE at once. The
// SETTINGS frame carries four settings; MaxDecoderHeaderTableSize stays
// unset because a fifth setting would change the record length. The window
// changes values only (INITIAL_WINDOW_SIZE and the WINDOW_UPDATE increment).
func NewHTTP2ClientConn(c *utls.UConn) (*http2.ClientConn, error) {
	// x/net/http2 takes receive windows only from the HTTP2Config of a
	// net/http Transport. This one only carries them; it never dials.
	carrier := &http.Transport{HTTP2: &http.HTTP2Config{
		MaxReceiveBufferPerConnection: cuventransport.TCPCarrierWindow,
		MaxReceiveBufferPerStream:     cuventransport.TCPCarrierWindow,
	}}
	transport, err := http2.ConfigureTransports(carrier)
	if err != nil {
		return nil, err
	}
	transport.DisableCompression = true
	transport.MaxHeaderListSize = maxHeaderListSize
	transport.ReadIdleTimeout = 0
	transport.StrictMaxConcurrentStreams = true
	return transport.NewClientConn(c)
}
