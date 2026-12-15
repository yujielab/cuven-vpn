package wg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.zx2c4.com/wireguard/device"
)

type capturedRequest struct {
	method, proto, path string
	header              http.Header
}

// The CONNECT-UDP request must not carry quic-go's default User-Agent or
// any other header that names the client library.
func TestHTTPS3RequestHeaders(t *testing.T) {
	tlsConfig, roots, _ := newTLSConfig(t, testServerName)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.Listen(socket, http3.ConfigureTLSConfig(tlsConfig), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	captured := make(chan capturedRequest, 1)
	server := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case captured <- capturedRequest{r.Method, r.Proto, r.URL.EscapedPath(), r.Header.Clone()}:
			default:
			}
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.ServeListener(listener)
	}()
	defer func() {
		server.Close()
		listener.Close()
		socket.Close()
		<-served
	}()

	relayKey := randomSharedKey(t)
	cfg := Config{
		Endpoint:      socket.LocalAddr().String(),
		PrivateKey:    base64.StdEncoding.EncodeToString(randomSharedKey(t)),
		PeerPublicKey: base64.StdEncoding.EncodeToString(randomSharedKey(t)),
		TransportKey:  base64.StdEncoding.EncodeToString(relayKey),
		HTTPS3:        true,
		ServerName:    testServerName,
		RootCAs:       roots,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tunnel, err := Open(ctx, cfg, 1280)
	if err == nil {
		tunnel.Close()
		t.Fatal("connected through a server that rejected CONNECT-UDP")
	}
	if !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("wanted the server's rejection, got %v", err)
	}
	var request capturedRequest
	select {
	case request = <-captured:
	default:
		t.Fatal("server did not receive the CONNECT-UDP request")
	}
	if request.method != http.MethodConnect || request.proto != cuventransport.ConnectUDPProtocol {
		t.Fatalf("request was %s with protocol %q", request.method, request.proto)
	}
	if want := cuventransport.ConnectUDPPathForKey(relayKey); request.path != want {
		t.Fatalf("request path %q, want %q", request.path, want)
	}
	if strings.Contains(strings.ToLower(request.path), "cuven") {
		t.Fatalf("request path %q names Cuven", request.path)
	}
	if _, ok := request.header["User-Agent"]; ok {
		t.Fatalf("request sent User-Agent %q", request.header.Get("User-Agent"))
	}
	names := make([]string, 0, len(request.header))
	for name, values := range request.header {
		names = append(names, name)
		for _, value := range values {
			if strings.Contains(strings.ToLower(value), "quic-go") || strings.Contains(strings.ToLower(value), "cuven") {
				t.Fatalf("header %s names the client: %q", name, value)
			}
		}
	}
	slices.Sort(names)
	if want := []string{"Authorization", "Capsule-Protocol", cuventransport.ClientHeader}; !slices.Equal(names, want) {
		t.Fatalf("request headers %v, want %v", names, want)
	}
	// The feature header has a fixed length and carries the session ID
	// and the requested cover level.
	value := request.header.Get(cuventransport.ClientHeader)
	features, ok := cuventransport.ParseClientFeatures(value)
	if !ok || len(value) != 95 || features.SessionID == ([cuventransport.SessionIDSize]byte{}) || features.CoverLevel != 0 {
		t.Fatalf("Cuven-Client %q parsed as %+v, %v", value, features, ok)
	}
	if !errors.Is(err, ErrRelayRejected) {
		t.Fatalf("rejection %v does not wrap ErrRelayRejected", err)
	}
}

// A relay with a self-signed certificate that names nothing, as
// cuven-wg-relay -generate-cert makes it, is reached by its IP address and
// authenticated by the pin alone. Without a pin the certificate is refused.
func TestHTTPS3SelfSignedRelayWithPin(t *testing.T) {
	env := newTestEnvWithName(t, true, 0, "")
	cfg := env.cfg
	cfg.ServerName = ""
	cfg.RootCAs = nil // The platform trust store does not know the certificate.
	digest := sha256.Sum256(env.leaf)
	wrong := digest
	wrong[0] ^= 1
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	t.Run("right pin", func(t *testing.T) {
		pinned := cfg
		pinned.CertificatePin = digest[:]
		tunnel, err := Open(ctx, pinned, 1280)
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	})
	t.Run("wrong pin", func(t *testing.T) {
		bad := cfg
		bad.CertificatePin = wrong[:]
		invalid, err := Open(ctx, bad, 1280)
		if err == nil {
			invalid.Close()
			t.Fatal("accepted a certificate that does not match the pin")
		}
		if !strings.Contains(err.Error(), errCertificatePin.Error()) {
			t.Fatalf("wanted a certificate pin rejection, got %v", err)
		}
		// The error names neither the expected nor the presented digest.
		message := strings.ToLower(err.Error())
		for _, value := range [][]byte{digest[:], wrong[:], digest[:8], wrong[:8]} {
			if strings.Contains(message, hex.EncodeToString(value)) ||
				strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(value)) {
				t.Fatalf("pin error exposes a digest: %v", err)
			}
		}
	})
	t.Run("no pin", func(t *testing.T) {
		invalid, err := Open(ctx, cfg, 1280)
		if err == nil {
			invalid.Close()
			t.Fatal("accepted a self-signed certificate without a pin")
		}
		if !strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "pinned") {
			t.Fatalf("wanted a certificate verification error, got %v", err)
		}
	})
	t.Run("no pin with trusted chain", func(t *testing.T) {
		// Trusting the certificate is not enough when it does not name the
		// address the client connects to.
		bad := cfg
		bad.RootCAs = env.cfg.RootCAs
		invalid, err := Open(ctx, bad, 1280)
		if err == nil {
			invalid.Close()
			t.Fatal("accepted a certificate that does not name the relay address")
		}
		if !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("wanted a certificate verification error, got %v", err)
		}
	})
}

// countingStream records how often the HTTPS/3 carrier fell back to a
// capsule on the request stream.
type countingStream struct {
	cuventransport.DatagramWriter
	tooLarge, capsules atomic.Int32
}

func (s *countingStream) SendDatagram(data []byte) error {
	err := s.DatagramWriter.SendDatagram(data)
	if _, ok := err.(*quic.DatagramTooLargeError); ok {
		s.tooLarge.Add(1)
	}
	return err
}

func (s *countingStream) TryWriteAll(data []byte) error {
	s.capsules.Add(1)
	return s.DatagramWriter.TryWriteAll(data)
}

// A policy that pads to the limit makes every envelope as large as allowed.
// After the first QUIC datagram that is too large, the learned limit keeps
// envelopes in datagrams instead of the stream fallback.
func TestHTTPS3LearnsDatagramLimit(t *testing.T) {
	env := newTestEnv(t, true, 0)
	policy := &maxPolicy{}
	cfg := env.cfg
	cfg.SizePolicy = policy
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	carrier := client.mgr.current.Load().conn.(*https3Carrier)
	counter := &countingStream{}
	carrier.writeMu.Lock()
	counter.DatagramWriter = carrier.writer.stream
	carrier.writer.stream = counter
	carrier.writeMu.Unlock()

	const packets = 20
	for range packets {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1000)
	}
	limited := 0
	for _, call := range policy.snapshot() {
		if call.direction != cuventransport.ClientToServer || call.minWire > call.maxWire {
			t.Fatalf("unexpected policy call %+v", call)
		}
		if call.maxWire < cuventransport.MaxDatagramSize {
			limited++
		}
	}
	if limited < packets {
		t.Fatalf("only %d policy calls used a learned datagram limit", limited)
	}
	// The limit may have been learned during the handshake, before the
	// counter was installed; at most one envelope pays for learning it.
	if n := counter.capsules.Load(); n > 1 {
		t.Fatalf("%d of %d padded envelopes fell back to capsules", n, packets)
	}
	if n := counter.tooLarge.Load(); n > 1 {
		t.Fatalf("%d datagrams were too large after the limit was learned", n)
	}
}

// Writes on the HTTPS/3 carrier never wait (carrierConn). quic-go blocks
// SendDatagram once 32 datagrams are queued, until its congestion controller
// sends one, which on a dead path does not happen before the connection
// closes; the carrier's queue drops instead and reports the data waiting.
func TestHTTPS3WritesNeverBlock(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, https3Options{
		endpoint:    env.endpoint,
		authority:   env.cfg.Endpoint,
		serverName:  testServerName,
		roots:       env.roots,
		relayKey:    env.relayKey,
		idleTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := pending.authorize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	carrier := conn.(*https3Carrier)
	defer carrier.Close()

	// The forwarder drops every datagram from now on, so the relay sees
	// none of these envelopes.
	env.quic.blocked.Store(true)
	envelope := make([]byte, 1000)
	written := make(chan error, 1)
	go func() {
		for range 2048 {
			if err := carrier.writePacket(envelope); err != nil {
				written <- err
				return
			}
			carrier.writeCover(envelope)
		}
		written <- nil
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("writes on a dead path blocked")
	}
	if !carrier.stats().queued {
		t.Fatal("data waiting on a dead path is not reported")
	}
	carrier.Close()
	if err := carrier.writePacket(envelope); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
	if carrier.writeCover(envelope) {
		t.Fatal("cover accepted after close")
	}
}

// The first relay probe rides in the request body (earlyProber): the relay
// reads it once it has authorized the request and acknowledges it, with no
// probe ever sent as a datagram.
func TestHTTPS3EarlyProbe(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, https3Options{
		endpoint:    env.endpoint,
		authority:   env.cfg.Endpoint,
		serverName:  testServerName,
		roots:       env.roots,
		relayKey:    env.relayKey,
		idleTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	var prober earlyProber = pending
	token := make([]byte, cuventransport.TokenSize)
	token[0] = 0x5a
	conn, codec, err := prober.authorizeWithProbe(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	read := make(chan []byte, 1)
	go func() {
		for {
			packet, err := conn.readPacket()
			if err != nil {
				close(read)
				return
			}
			if kind, payload, err := codec.Open(cuventransport.ServerToClient, packet); err == nil && kind == cuventransport.ProbeAck {
				read <- payload
				return
			}
		}
	}()
	select {
	case payload, ok := <-read:
		if !ok || !bytes.Equal(payload, token) {
			t.Fatalf("relay acknowledged %x (open %v), want %x", payload, ok, token)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the relay never acknowledged the early probe")
	}
}

// With a wrong relay key the early probe's request reaches the decoy: however
// the relay ends the stream (an answer, or STOP_SENDING before the capsule is
// written), the result is a rejection, never a path failure.
func TestHTTPS3EarlyProbeWrongKey(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	wrong := bytes.Clone(env.relayKey)
	wrong[0] ^= 1
	for range 5 {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		pending, err := dialHTTPS3(ctx, https3Options{
			endpoint:    env.endpoint,
			authority:   env.cfg.Endpoint,
			serverName:  testServerName,
			roots:       env.roots,
			relayKey:    wrong,
			idleTimeout: time.Minute,
		})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var prober earlyProber = pending
		conn, _, err := prober.authorizeWithProbe(ctx, make([]byte, cuventransport.TokenSize))
		cancel()
		if err == nil {
			conn.Close()
			t.Fatal("a wrong relay key was accepted")
		}
		if !errors.Is(err, ErrRelayRejected) {
			t.Fatalf("wrong key: %v, want ErrRelayRejected", err)
		}
	}
}

// With wire shaping on, the HTTP/3 carrier still connects, authorizes and
// carries the early probe, with and without the QUIC persona.
func TestHTTPS3WireShaping(t *testing.T) {
	was := WireShaping()
	SetWireShaping(true)
	t.Cleanup(func() { SetWireShaping(was) }) // restore, not off: the default is on (2026-12 Solomon push)
	t.Run("stock", TestHTTPS3EarlyProbe)
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false) })
	t.Run("persona", TestHTTPS3EarlyProbe)
}

// A server that ends the CONNECT-UDP stream both ways without any response
// (after or before the early probe's capsule is written) is a path failure,
// never ErrRelayRejected: only an answer rejects, so the race keeps trying
// other endpoints.
func TestHTTPS3EarlyProbeNoAnswerIsNotRejection(t *testing.T) {
	serverTLS, roots, _ := newTLSConfig(t, testServerName)
	serverTLS = http3.ConfigureTLSConfig(serverTLS.Clone())
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		TLSConfig:       serverTLS,
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			str := w.(http3.HTTPStreamer).HTTPStream()
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
			str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
		}),
	}
	go server.Serve(udp)
	t.Cleanup(func() { server.Close(); udp.Close() })
	endpoint := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	for range 5 {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		pending, err := dialHTTPS3(ctx, https3Options{
			endpoint:    endpoint,
			authority:   endpoint.String(),
			serverName:  testServerName,
			roots:       roots,
			relayKey:    make([]byte, 32),
			idleTimeout: time.Minute,
		})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var prober earlyProber = pending
		_, _, err = prober.authorizeWithProbe(ctx, make([]byte, cuventransport.TokenSize))
		cancel()
		if err == nil || errors.Is(err, ErrRelayRejected) {
			t.Fatalf("no answer: %v, want a path failure", err)
		}
	}
}

// recordingDatagramStream records which send method each datagram used.
type recordingDatagramStream struct {
	normal, bypass int
	limit          int // refuse datagrams larger than this (0: none)
}

func (r *recordingDatagramStream) SendDatagram(b []byte) error {
	if r.limit > 0 && len(b) > r.limit {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(r.limit)}
	}
	r.normal++
	return nil
}

func (r *recordingDatagramStream) SendDatagramBypass(b []byte) error {
	if r.limit > 0 && len(b) > r.limit {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(r.limit)}
	}
	r.bypass++
	return nil
}

func (r *recordingDatagramStream) TryWriteAll([]byte) error { return nil }

// D15-I14 on the carrier: the bypass writer uses quic-go patch 15's
// SendDatagramBypass with the same learned limit; the carrier uses it only
// with the policy flag on and tcc granted by the relay, so today (WP-NEG not
// landed: RelayFeatures has no Granted) it stays inert.
func TestHTTPS3DatagramBypass(t *testing.T) {
	stream := &recordingDatagramStream{}
	limiter := newDatagramLimiter(stream, 0)
	if err := (bypassWriter{limiter}).SendDatagram(make([]byte, 100)); err != nil || stream.bypass != 1 || stream.normal != 0 {
		t.Fatalf("bypass writer: %v, %d bypass, %d normal", err, stream.bypass, stream.normal)
	}
	if err := limiter.SendDatagram(make([]byte, 100)); err != nil || stream.normal != 1 {
		t.Fatalf("normal writer: %v", err)
	}
	stream.limit = 50
	_ = (bypassWriter{limiter}).SendDatagram(make([]byte, 100))
	if got := limiter.maxEnvelope(time.Now()); got >= cuventransport.MaxDatagramSize {
		t.Fatalf("the bypass writer did not learn the limit (%d)", got)
	}
	c := &https3Carrier{}
	if c.bypassing() {
		t.Fatal("bypassing by default")
	}
	c.setDatagramBypass(true)
	if _, granted := any(c.features).(granter); !granted && c.bypassing() {
		t.Fatal("bypassing without tcc granted")
	}
}

// eligibleCarrier records which envelopes the manager marked as eligible for
// the datagram congestion-control bypass.
type eligibleCarrier struct {
	fixedLimitCarrier
	eligible, plain int
}

func (c *eligibleCarrier) writePacket(p []byte) error { c.plain++; return nil }
func (c *eligibleCarrier) writeBypassEligible(p []byte) error {
	c.eligible++
	return nil
}

// Only inner WireGuard data may use the bypass (D15-I14, the rule agreed with
// agile): a Data envelope with a WireGuard transport message with content.
// Probes, keepalives (the keepers' included) and handshakes stay under the
// congestion window (review of e14dbdb).
func TestHTTPS3BypassEligibility(t *testing.T) {
	codec, err := cuventransport.NewCodecVersion(make32(2), cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	carrier := &eligibleCarrier{fixedLimitCarrier: fixedLimitCarrier{limit: cuventransport.MaxDatagramSize}}
	m := newTestManager()
	ac := &activeCarrier{conn: carrier, codec: codec}
	m.current.Store(ac)
	data := make([]byte, 200)
	binary.LittleEndian.PutUint32(data, device.MessageTransportType)
	handshake := make([]byte, device.MessageInitiationSize)
	binary.LittleEndian.PutUint32(handshake, device.MessageInitiationType)
	keepalive := make([]byte, device.MessageKeepaliveSize)
	binary.LittleEndian.PutUint32(keepalive, device.MessageTransportType)
	for _, c := range []struct {
		name     string
		kind     cuventransport.Kind
		payload  []byte
		eligible bool
	}{
		{"data", cuventransport.Data, data, true},
		{"keepalive", cuventransport.Data, keepalive, false},
		{"handshake initiation", cuventransport.Data, handshake, false},
		{"probe", cuventransport.Probe, make([]byte, 16), false},
	} {
		carrier.eligible, carrier.plain = 0, 0
		if _, err := m.send(ac, c.kind, c.payload); err != nil {
			t.Fatal(err)
		}
		if (carrier.eligible == 1) != c.eligible || carrier.eligible+carrier.plain != 1 {
			t.Fatalf("%s: %d eligible, %d plain", c.name, carrier.eligible, carrier.plain)
		}
	}
	m.current.Store(nil)
}

// The carrier reads quic-go patch 20: the largest DATAGRAM payload the
// connection accepts now (D17-E2).
func TestHTTPS3MaxDatagramPayload(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pending, err := dialHTTPS3(ctx, https3Options{
		endpoint: env.endpoint, authority: env.cfg.Endpoint, serverName: testServerName,
		roots: env.roots, relayKey: env.relayKey, idleTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := pending.authorize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	carrier := conn.(*https3Carrier)
	defer carrier.Close()
	n := carrier.maxDatagramPayload()
	if raw := carrier.conn.MaxDatagramPayload(); n < 1000 || n != raw-carrier.writer.prefix {
		t.Fatalf("maxDatagramPayload %d (the connection's %d, prefix %d)", n, raw, carrier.writer.prefix)
	}
	// One envelope of that size goes as one DATAGRAM: the writer learns no
	// smaller limit (one more byte would teach it one).
	before := carrier.writer.maxEnvelope(time.Now())
	if err := cuventransport.SendConnectUDP(carrier.writer, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	if after := carrier.writer.maxEnvelope(time.Now()); after != before {
		t.Fatalf("an envelope of maxDatagramPayload bytes did not fit a DATAGRAM (limit %d → %d)", before, after)
	}
}
