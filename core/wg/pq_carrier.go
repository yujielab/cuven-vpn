package wg

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// DESIGN19 PRIV-1 (closes I12b's recorded deviation): the rotation and the revert ride the live carrier connection
// as one more request (an HTTP/3 request on the QUIC connection, or an HTTP/2 stream on the TCP carrier's), with
// request and answer padded to pqpsk.PaddedSize, instead of a separate TCP connection that a passive observer can
// see and tell apart. It is used when the relay granted pqi on the carrier and the carrier's own TLS key exchange
// is the hybrid X25519MLKEM768, so the request rides a post-quantum outer layer as well as producing the inner
// pre-shared key. Otherwise the separate connection (pqr) is used, unless Config.PQInCarrierOnly is set with the
// switch on: then the rotation fails closed (errPQInCarrier).

// sideRequester is a carrier connection that carries one more request beside the tunnel.
type sideRequester interface {
	// sideSession is the connection's TLS session, for the exporter and the bearer.
	sideSession() cuventransport.TLSSession
	// sideAuthorization is the bearer of relayKey on this connection (HTTP/3's or HTTP/2's).
	sideAuthorization(relayKey []byte) (string, error)
	// sideRoundTrip POSTs body to path and returns the status and at most limit+1 bytes of the answer.
	sideRoundTrip(ctx context.Context, path, authorization string, body []byte, limit int) (int, []byte, error)
}

var (
	_ sideRequester = (*https3Carrier)(nil)
	_ sideRequester = (*tcpCarrier)(nil)
)

// pqOuterGroup is the TLS key exchange the in-carrier rotation requires of the carrier.
const pqOuterGroup = tls.X25519MLKEM768

// errPQInCarrier is a rotation that Config.PQInCarrierOnly kept off the separate connection.
var errPQInCarrier = errors.Join(ErrPostQuantumUnavailable,
	errors.New("the carrier connection cannot carry the rotation (no pqi grant or no hybrid key exchange)"))

// pqInCarrier returns the active carrier when it can carry the rotation: pqi granted and the hybrid key exchange.
func (m *carrierManager) pqInCarrier() (sideRequester, bool) {
	ac := m.current.Load()
	if ac == nil {
		return nil, false
	}
	side, ok := ac.conn.(sideRequester)
	if !ok || !ac.conn.relayFeatures().Granted(cuventransport.NegPQI) || ac.conn.stats().keyExchange != pqOuterGroup {
		return nil, false
	}
	return side, true
}

// requestInCarrier is request on the carrier connection: the body padded, the answer unpadded for op.
func (r *pqRotator) requestInCarrier(ctx context.Context, side sideRequester, op byte, sign func(ekm []byte) ([]byte, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pqRotateTimeout)
	defer cancel()
	session := side.sideSession()
	ekm, err := session.ExportKeyingMaterial(pqpsk.ExporterLabel, nil, pqpsk.EKMSize)
	if err != nil {
		return nil, err
	}
	defer clear(ekm)
	body, err := sign(ekm)
	if err != nil {
		return nil, err
	}
	authorization, err := side.sideAuthorization(r.relayKey)
	if err != nil {
		return nil, err
	}
	status, answer, err := side.sideRoundTrip(ctx, cuventransport.PQPathForKey(r.relayKey), authorization,
		pqpsk.PadRequest(body), pqpsk.PaddedSize)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, errPQRotation
	}
	ct, err := pqpsk.UnpadAnswer(op, answer)
	if err != nil {
		return nil, errPQRotation
	}
	return ct, nil
}
