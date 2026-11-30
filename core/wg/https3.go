package wg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// datagramLimitLifetime is how long a learned QUIC datagram limit is kept
// before full-size envelopes are tried again, since path MTU discovery can
// raise the limit.
const datagramLimitLifetime = 30 * time.Second

type https3Options struct {
	authority  string
	serverName string
	roots      *x509.CertPool
	pin        []byte
	relayKey   []byte
	policy     cuventransport.SizePolicy
	// idleTimeout and keepAlive configure dead-path detection; see
	// healthConfig.quicIdle.
	idleTimeout time.Duration
	keepAlive   time.Duration
}

type https3Carrier struct {
	socket *net.UDPConn
	conn   *quic.Conn
	stream *http3.RequestStream
	writer *datagramLimiter

	ctx      context.Context
	cancel   context.CancelFunc
	incoming chan []byte
	writeMu  sync.Mutex
	close    sync.Once
}

func dialHTTPS3Relay(ctx context.Context, endpoint netip.AddrPort, port uint16, opts https3Options) (*relaySession, error) {
	host, endpointPort, _ := net.SplitHostPort(opts.authority)
	serverName := opts.serverName
	if serverName == "" {
		serverName = host
		if addr, err := netip.ParseAddr(serverName); err == nil {
			serverName = addr.WithZone("").String()
		}
	}
	network := "udp6"
	if endpoint.Addr().Is4() {
		network = "udp4"
	}
	socket, err := net.ListenUDP(network, &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	var connection *quic.Conn
	keepOpen := false
	defer func() {
		if !keepOpen {
			if connection != nil {
				_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
			}
			_ = socket.Close()
		}
	}()
	tlsConfig := &tls.Config{
		ServerName: serverName,
		RootCAs:    opts.roots,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
	}
	if len(opts.pin) != 0 {
		// The pin alone authenticates the relay, so a self-signed
		// certificate on a bare IP address works. crypto/tls still checks
		// the handshake signature against the leaf's key, and
		// VerifyConnection runs although chain and name checks are skipped.
		tlsConfig.RootCAs = nil
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = verifyCertificatePin(bytes.Clone(opts.pin))
	}
	connection, err = quic.Dial(ctx, socket, net.UDPAddrFromAddrPort(endpoint), tlsConfig, &quic.Config{
		EnableDatagrams:                true,
		MaxIncomingStreams:             -1,
		MaxIncomingUniStreams:          8,
		InitialStreamReceiveWindow:     64 << 10,
		MaxStreamReceiveWindow:         256 << 10,
		InitialConnectionReceiveWindow: 256 << 10,
		MaxConnectionReceiveWindow:     1 << 20,
		MaxIdleTimeout:                 opts.idleTimeout,
		KeepAlivePeriod:                opts.keepAlive,
	})
	if err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 TLS handshake: %w", err)
	}

	stopCancellation := context.AfterFunc(ctx, func() {
		_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	})
	defer stopCancellation()
	transport := http3.Transport{
		EnableDatagrams:        true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	client := transport.NewClientConn(connection)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-connection.Context().Done():
		return nil, context.Cause(connection.Context())
	case <-client.ReceivedSettings():
		settings := client.Settings()
		if !settings.EnableExtendedConnect || !settings.EnableDatagrams ||
			!connection.ConnectionState().SupportsDatagrams.Remote {
			return nil, errors.New("Cuven HTTPS/3 relay does not support CONNECT-UDP datagrams")
		}
	}
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 open request stream: %w", err)
	}
	tlsState := connection.ConnectionState().TLS
	authorization, err := cuventransport.HTTPS3Authorization(opts.relayKey, tlsState)
	if err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 session authorization: %w", err)
	}
	request := &http.Request{
		Method: http.MethodConnect,
		Proto:  cuventransport.ConnectUDPProtocol,
		URL: &url.URL{
			Scheme: "https",
			Host:   net.JoinHostPort(serverName, endpointPort),
			Path:   cuventransport.ConnectUDPPathForKey(opts.relayKey),
		},
		Header: http.Header{
			http3.CapsuleProtocolHeader: []string{cuventransport.ConnectUDPCapsuleValue},
			"Authorization":             []string{authorization},
			// quic-go sends "quic-go HTTP/3" unless the header is present;
			// an empty value omits it.
			"User-Agent": []string{""},
		},
	}
	if err := stream.SendRequestHeader(request); err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 CONNECT-UDP request: %w", err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 CONNECT-UDP response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Cuven HTTPS/3 relay rejected CONNECT-UDP (HTTP %d)", response.StatusCode)
	}
	if strings.TrimSpace(response.Header.Get(http3.CapsuleProtocolHeader)) != cuventransport.ConnectUDPCapsuleValue {
		return nil, errors.New("Cuven HTTPS/3 relay did not negotiate the capsule protocol")
	}
	codec, err := cuventransport.NewHTTPS3Codec(opts.relayKey, tlsState, stream.StreamID())
	if err != nil {
		return nil, fmt.Errorf("Cuven HTTPS/3 session key: %w", err)
	}
	codec = codec.WithSizePolicy(opts.policy)
	if !stopCancellation() {
		return nil, ctx.Err()
	}

	liveCtx, cancel := context.WithCancel(connection.Context())
	carrier := &https3Carrier{
		socket: socket, conn: connection, stream: stream,
		writer: newDatagramLimiter(stream, stream.StreamID()),
		ctx:    liveCtx, cancel: cancel, incoming: make(chan []byte, packetQueueSize),
	}
	keepOpen = true
	go carrier.receiveDatagrams()
	go carrier.receiveCapsules()
	return &relaySession{relayCarrier: carrier, codec: codec}, nil
}

func (s *https3Carrier) receiveDatagrams() {
	defer s.Close()
	for {
		data, err := s.stream.ReceiveDatagram(s.ctx)
		if err != nil {
			return
		}
		if envelope, ok := cuventransport.ParseConnectUDPDatagram(data); ok {
			s.enqueue(envelope)
		}
	}
}

func (s *https3Carrier) receiveCapsules() {
	defer s.Close()
	parser := http3.NewCapsuleParser(s.stream)
	var scratch [cuventransport.MaxDatagramSize]byte
	for {
		envelope, err := cuventransport.ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil {
			return
		}
		if len(s.incoming) < cap(s.incoming) {
			s.enqueue(slices.Clone(envelope))
		}
	}
}

func (s *https3Carrier) enqueue(envelope []byte) {
	select {
	case s.incoming <- envelope:
	default:
	}
}

func (s *https3Carrier) readPacket(_ []byte) ([]byte, error) {
	select {
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	case packet := <-s.incoming:
		return packet, nil
	}
}

func (s *https3Carrier) writePacket(packet []byte) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return cuventransport.SendConnectUDP(s.writer, packet)
}

func (s *https3Carrier) maxEnvelope() int {
	return s.writer.maxEnvelope(time.Now())
}

func (s *https3Carrier) done() <-chan struct{} { return s.ctx.Done() }

func (s *https3Carrier) packetsReceived() uint64 {
	return s.conn.ConnectionStats().PacketsReceived
}

func (s *https3Carrier) localPort() uint16 {
	return uint16(s.socket.LocalAddr().(*net.UDPAddr).Port)
}

func (s *https3Carrier) Close() error {
	s.close.Do(func() {
		s.cancel()
		_ = s.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		_ = s.socket.Close()
	})
	return nil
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

// datagramLimiter learns the largest envelope the QUIC connection accepts as
// a datagram, so padding does not push envelopes onto the capsule fallback.
// Writes are serialized by the caller; maxEnvelope may run concurrently.
type datagramLimiter struct {
	stream cuventransport.DatagramWriter
	// prefix is the quarter stream ID and context ID that precede each
	// envelope in a QUIC DATAGRAM frame.
	prefix int
	limit  atomic.Pointer[learnedLimit]
}

type learnedLimit struct {
	envelope int
	expires  time.Time
}

func newDatagramLimiter(stream cuventransport.DatagramWriter, id quic.StreamID) *datagramLimiter {
	return &datagramLimiter{stream: stream, prefix: quicvarint.Len(uint64(id/4)) + 1}
}

func (w *datagramLimiter) maxEnvelope(now time.Time) int {
	if limit := w.limit.Load(); limit != nil && now.Before(limit.expires) {
		return limit.envelope
	}
	return cuventransport.MaxDatagramSize
}

func (w *datagramLimiter) SendDatagram(data []byte) error {
	err := w.stream.SendDatagram(data)
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		envelope := min(max(1, int(tooLarge.MaxDatagramPayloadSize)-w.prefix), cuventransport.MaxDatagramSize)
		w.limit.Store(&learnedLimit{envelope: envelope, expires: time.Now().Add(datagramLimitLifetime)})
	}
	return err
}

func (w *datagramLimiter) TryWriteAll(data []byte) error {
	return w.stream.TryWriteAll(data)
}
