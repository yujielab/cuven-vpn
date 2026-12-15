package wg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.zx2c4.com/wireguard/device"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// DESIGN15 I12b on the client (WP-PQ, 实验性 后量子前向安全): before the first WireGuard handshake, and every
// pqRotateEvery after, the client rotates the peer's pre-shared key with ML-KEM-768 (package pqpsk) and sets the
// result on its device. PSK' lives only in memory. The rotation runs on its own TLS connection to the relay (TCP,
// with the carrier's pin and Chrome hello), authorized with the relay key's HTTP/2 bearer like the speed test.

const (
	pqRotateTimeout = 15 * time.Second
	pqRotateEvery   = 2 * time.Hour
	// pqRevertAfter is how long a client without the switch waits for its first handshake before it asks the
	// relay to restore its static key.
	pqRevertAfter = 5 * time.Second
	// pqRotateAttempts bounds the retries of a periodic rotation, pqRotateBackoff apart: a lost answer leaves
	// the relay on a key the client never saw, and only a new rotation repairs that; a failure before the
	// helper changed anything leaves the tunnel working on its current key meanwhile.
	pqRotateAttempts = 3
	pqRotateBackoff  = time.Minute
)

// pqBits returns the positions the client asks for: Config.Negotiate, and pqr and pqi on HTTPS carriers. pqr is
// asked for even with the switch off, so a client learns whether the relay serves rotations and can ask it to
// restore a static key; pqi asks for them on the carrier connection (DESIGN19 PRIV-1, pq_carrier.go).
func pqBits(cfg Config) cuventransport.NegSet {
	bits := cfg.Negotiate
	if cfg.DownstreamShaping {
		bits = bits.With(cuventransport.NegShp)
	}
	if cfg.HTTPS3 {
		bits = bits.With(cuventransport.NegPQR).With(cuventransport.NegPQI)
	}
	// LOSSY-E (flow_dup.go): the relay's copies toward this client only when its own switch is on.
	if cfg.HTTPS3 && flowDuplication(cfg) {
		bits = bits.With(cuventransport.NegDup)
	}
	// ENVELOPE-V4 (envelope_v4.go): the AEAD choice goes with the ask and comes back with the grant.
	if cfg.HTTPS3 && (cfg.EnvelopeV4 || envelopeV4Default.Load()) {
		bits = bits.With(cuventransport.NegEV4)
		if !hasHardwareAES() {
			bits = bits.With(cuventransport.NegE4C)
		}
	}
	return bits
}

// newPQRotator prepares rotations for the tunnel's peer.
func newPQRotator(cfg Config, m *carrierManager, relayKey []byte, keys *peerKeys) (*pqRotator, error) {
	priv, err := ecdh.X25519().NewPrivateKey(keys.private[:])
	if err != nil {
		return nil, err
	}
	dh, err := pqpsk.DH(keys.private[:], keys.public[:])
	if err != nil {
		return nil, errPQRotation
	}
	r := &pqRotator{
		endpoint: m.currentEndpoint, hint: m.currentHint, serverName: tlsServerName(cfg.Endpoint, cfg.ServerName),
		roots: cfg.RootCAs, pin: cfg.CertificatePin, relayKey: relayKey, dh: dh,
		inCarrier: m.pqInCarrier, inCarrierOnly: (cfg.PQPresharedKeyRotation || cfg.PQRotateAlongside || cfg.PQEarlyIfGranted) && cfg.PQInCarrierOnly,
	}
	r.caches = m.caches
	copy(r.device[:], priv.PublicKey().Bytes())
	if keys.hasPSK {
		r.static = bytes.Clone(keys.preshared[:])
	}
	return r, nil
}

// rotatePeriodically rotates every pqRotateEvery until ctx ends. When every attempt fails, the tunnel fails
// closed: the relay may already use a key this device never received.
func (t *Tunnel) rotatePeriodically(ctx context.Context, r *pqRotator, peer [32]byte) {
	defer r.clear()
	ticker := time.NewTicker(pqRotateEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var err error
		for attempt := range pqRotateAttempts {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(pqRotateBackoff):
				}
			}
			var psk []byte
			if psk, err = r.rotate(ctx); err == nil {
				err = setPresharedKey(t.device, peer, psk)
				clear(psk)
				break
			}
		}
		if err != nil && ctx.Err() == nil {
			t.mgr.fail(errors.Join(ErrPostQuantumUnavailable, err))
			return
		}
	}
}

// errPQRotation wraps ErrPostQuantumUnavailable for a relay that did not grant pqr or refused the rotation.
var errPQRotation = errors.Join(ErrPostQuantumUnavailable, errors.New("the relay rotated no pre-shared key"))

// pqRotator runs rotations and reverts against one relay.
type pqRotator struct {
	endpoint func() netip.AddrPort
	// hint and sessionCache are the TCP carrier's: the rotation connection leaves on the carrier's path, outside
	// the tunnel, with the carrier's ClientHello and resumption, so it looks like the browser's second connection
	// to the same site.
	hint       func() netpath.Hint
	caches     *SessionCaches
	serverName string
	roots      *x509.CertPool
	pin        []byte
	relayKey   []byte
	device     [pqpsk.KeySize]byte
	dh         []byte // DH(device private, server public)
	static     []byte // The static pre-shared key, nil for none.
	// inCarrier returns the carrier connection when it can carry the request (PRIV-1); nil in tests of the
	// separate connection. inCarrierOnly refuses the separate connection.
	inCarrier     func() (sideRequester, bool)
	inCarrierOnly bool
}

// request POSTs the body of operation op to the rotation path and returns the answer's body: on the carrier
// connection, padded, when it can carry it (PRIV-1), else (or when that fails) on a new connection unless
// inCarrierOnly. sign builds the body from the connection's exporter.
func (r *pqRotator) request(ctx context.Context, op byte, sign func(ekm []byte) ([]byte, error)) ([]byte, error) {
	if r.inCarrier != nil {
		if side, ok := r.inCarrier(); ok {
			answer, err := r.requestInCarrier(ctx, side, op, sign)
			if err == nil || r.inCarrierOnly || ctx.Err() != nil {
				return answer, err
			}
			// Without PQInCarrierOnly a failure in the carrier (a swap mid-request, a busy relay) may use the
			// separate connection; a request the helper already applied is simply applied again (a new rotation,
			// or the same revert).
		}
	}
	if r.inCarrierOnly {
		return nil, errPQInCarrier
	}
	return r.requestSeparate(ctx, sign)
}

// requestSeparate is request on a new TLS connection (pqr, DESIGN15 I12b): unpadded.
func (r *pqRotator) requestSeparate(ctx context.Context, sign func(ekm []byte) ([]byte, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, pqRotateTimeout)
	defer cancel()
	var hint netpath.Hint
	if r.hint != nil {
		hint = r.hint()
	}
	endpoint := r.endpoint()
	raw, err := netpath.DialTCP(ctx, endpoint, hint)
	if err != nil {
		return nil, err
	}
	var sessionCache utls.ClientSessionCache
	if r.caches != nil {
		sessionCache = r.caches.forEndpoint(endpoint).utls // per address (caches_scope.go)
	}
	uconn, err := chrometls.Client(ctx, raw, chrometls.Options{
		ServerName: r.serverName, RootCAs: r.roots, Pin: r.pin, SessionCache: sessionCache,
	})
	if err != nil {
		return nil, err
	}
	defer uconn.Close()
	client, err := chrometls.NewHTTP2ClientConn(uconn)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	session := chrometls.Session(uconn)
	ekm, err := session.ExportKeyingMaterial(pqpsk.ExporterLabel, nil, pqpsk.EKMSize)
	if err != nil {
		return nil, err
	}
	defer clear(ekm)
	body, err := sign(ekm)
	if err != nil {
		return nil, err
	}
	authorization, err := cuventransport.HTTPS2Authorization(r.relayKey, session)
	if err != nil {
		return nil, err
	}
	host := r.serverName
	if host == "" {
		host = r.endpoint().String()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://"+host+cuventransport.PQPathForKey(r.relayKey), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := client.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, pqpsk.CTSize+1))
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, errPQRotation
	}
	return answer, nil
}

// rotate returns a new PSK'.
func (r *pqRotator) rotate(ctx context.Context) ([]byte, error) {
	var rotation *pqpsk.Rotation
	ct, err := r.request(ctx, pqpsk.OpRotate, func(ekm []byte) ([]byte, error) {
		var err error
		rotation, err = pqpsk.NewRotation(r.device, r.dh, ekm)
		if err != nil {
			return nil, err
		}
		return rotation.Body(), nil
	})
	if err != nil {
		return nil, err
	}
	if len(ct) != pqpsk.CTSize {
		return nil, errPQRotation
	}
	return rotation.Finish(ct, r.static, r.dh)
}

// revert asks the relay to restore the static key, for a client that runs without the switch on a relay that
// may still hold a rotated key for it.
func (r *pqRotator) revert(ctx context.Context) error {
	_, err := r.request(ctx, pqpsk.OpRevert, func(ekm []byte) ([]byte, error) {
		return pqpsk.RevertRequest(r.device, r.dh, ekm)
	})
	return err
}

func (r *pqRotator) clear() {
	clear(r.dh)
	clear(r.static)
}

// setPresharedKey replaces the peer's pre-shared key on dev from a buffer that is cleared afterwards. The current
// session keeps its keys; the next handshake uses psk.
func setPresharedKey(dev *device.Device, peer [32]byte, psk []byte) error {
	buf := make([]byte, 0, 256)
	defer func() { clear(buf[:cap(buf)]) }()
	buf = append(buf, "public_key="...)
	buf = hex.AppendEncode(buf, peer[:])
	buf = append(buf, "\nupdate_only=true\npreshared_key="...)
	buf = hex.AppendEncode(buf, psk)
	buf = append(buf, '\n')
	return dev.IpcSetOperation(bytes.NewReader(buf))
}
