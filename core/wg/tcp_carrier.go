package wg

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"

	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// tcpDialOptions configures one TCP carrier connection. The carrier manager
// (unit 1) fills it; the fields are fixed by SPEC4.
type tcpDialOptions struct {
	// endpoint is the relay address: the QR host's address and port.
	endpoint netip.AddrPort
	// authority is the :authority of the request, as for HTTPS/3: the
	// server name (or IP literal) and the QR port.
	authority string
	// serverName is the TLS server name. No SNI is sent for an IP literal.
	serverName string
	// roots verifies the relay certificate when pin is empty; nil selects
	// the system roots.
	roots *x509.CertPool
	// pin, when set, is the SHA-256 digest of the relay's leaf certificate
	// and alone authenticates the relay.
	pin      []byte
	relayKey []byte
	// policy pads envelopes; nil selects the default buckets.
	policy cuventransport.SizePolicy
	hint   netpath.Hint
	// sessionCache resumes TLS sessions; it is shared per profile.
	sessionCache utls.ClientSessionCache
	// client is sent as the Cuven-Client request header.
	client cuventransport.ClientFeatures
}

var (
	// errTCPCarrierRejected: the relay answered the carrier request with a
	// status other than 200, or with 200 but without the capsule protocol.
	errTCPCarrierRejected = fmt.Errorf("%w (TCP carrier)", ErrRelayRejected)
	// errTCPCarrierNoResponse: the relay sent no response headers within the
	// authorize deadline. An origin behind an older relay's decoy can do
	// this; carrier selection treats it like errTCPCarrierRejected.
	errTCPCarrierNoResponse = errors.New("Cuven relay did not answer the TCP carrier request")
	// errTCPCarrierUnavailable is returned by the Step 0 stub only.
	errTCPCarrierUnavailable = errors.New("TCP carrier is not available in this build")
)

// tcpCarrier is the TCP fallback carrier: uTLS with a Chrome ClientHello,
// HTTP/2, and one POST stream of RFC 9297 DATAGRAM capsules.
//
// Step 0 stub: unit 2 implements it; dialTCPCarrier, authorize and the
// carrierConn methods are fixed.
type tcpCarrier struct {
	_ [0]func()
}

var _ carrierConn = (*tcpCarrier)(nil)

// dialTCPCarrier runs phase 1: TCP and the TLS handshake, with nothing sent
// at the HTTP/2 layer yet.
func dialTCPCarrier(ctx context.Context, o tcpDialOptions) (*tcpCarrier, error) {
	_, _ = ctx, o
	return nil, errTCPCarrierUnavailable
}

// authorize runs phase 2: the HTTP/2 preface and the POST request in one
// flight, then the response. It returns the stream's envelope codec, with the
// size policy applied, or an error wrapping errTCPCarrierRejected or
// errTCPCarrierNoResponse.
func (c *tcpCarrier) authorize(ctx context.Context) (*cuventransport.Codec, error) {
	_ = ctx
	return nil, errTCPCarrierUnavailable
}

// abandon closes a phase 1 connection that lost the carrier race. Unit 2
// keeps it open, idle, for a random 2 to 8 seconds first.
func (c *tcpCarrier) abandon() {}

func (c *tcpCarrier) kind() Carrier               { return CarrierTCP }
func (c *tcpCarrier) readPacket() ([]byte, error) { return nil, errTCPCarrierUnavailable }
func (c *tcpCarrier) writePacket([]byte) error    { return errTCPCarrierUnavailable }
func (c *tcpCarrier) writeCover([]byte) bool      { return false }
func (c *tcpCarrier) maxEnvelope() int            { return cuventransport.MaxDatagramSize }
func (c *tcpCarrier) stats() carrierStats         { return carrierStats{} }
func (c *tcpCarrier) packetsReceived() uint64     { return 0 }
func (c *tcpCarrier) relayFeatures() cuventransport.RelayFeatures {
	return cuventransport.RelayFeatures{}
}
func (c *tcpCarrier) migrate(context.Context, netpath.Hint) error {
	return netpath.ErrMigrationUnsupported
}
func (c *tcpCarrier) done() <-chan struct{} {
	closed := make(chan struct{})
	close(closed)
	return closed
}
func (c *tcpCarrier) Close() error { return nil }
