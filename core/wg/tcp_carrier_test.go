package wg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// tcpRelay is a Cuven relay serving HTTP/3 and the TCP carrier, with a fake
// WireGuard server behind it.
type tcpRelay struct {
	endpoint netip.AddrPort
	roots    *x509.CertPool
	pin      []byte
	key      []byte
	upstream *net.UDPConn
}

func tcpStartRelay(t *testing.T, opts cuventransport.HTTPS3Options) *tcpRelay {
	t.Helper()
	serverTLS, roots, der := newTLSConfig(t, "relay.test")
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	r := &tcpRelay{
		endpoint: listener.Addr().(*net.TCPAddr).AddrPort(), roots: roots, pin: pin[:],
		key: randomSharedKey(t), upstream: upstream,
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, listener, serverTLS, serverTLS, cuventransport.RelayConfig{
			Key: r.key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(),
		}, opts)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return r
}

func (r *tcpRelay) options(client cuventransport.ClientFeatures) tcpDialOptions {
	return tcpDialOptions{
		endpoint:   r.endpoint,
		authority:  "relay.test:" + strconv.Itoa(int(r.endpoint.Port())),
		serverName: "relay.test",
		roots:      r.roots,
		relayKey:   r.key,
		client:     client,
	}
}

func tcpOpen(t *testing.T, o tcpDialOptions) (*tcpCarrier, *cuventransport.Codec) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	carrier, err := dialTCPCarrier(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { carrier.Close() })
	codec, err := carrier.authorize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return carrier, codec
}

func tcpSend(t *testing.T, carrier *tcpCarrier, codec *cuventransport.Codec, kind cuventransport.Kind, payload []byte) {
	t.Helper()
	envelope, err := codec.Seal(cuventransport.ClientToServer, kind, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := carrier.writePacket(envelope); err != nil {
		t.Fatal(err)
	}
}

func tcpReceive(t *testing.T, carrier *tcpCarrier, codec *cuventransport.Codec) (cuventransport.Kind, []byte) {
	t.Helper()
	type result struct {
		packet []byte
		err    error
	}
	results := make(chan result, 1)
	go func() {
		packet, err := carrier.readPacket()
		results <- result{bytes.Clone(packet), err}
	}()
	select {
	case r := <-results:
		if r.err != nil {
			t.Fatal(r.err)
		}
		kind, payload, err := codec.Open(cuventransport.ServerToClient, r.packet)
		if err != nil {
			t.Fatal(err)
		}
		return kind, payload
	case <-time.After(3 * time.Second):
		t.Fatal("no envelope from the relay")
	}
	return 0, nil
}

func tcpProbe(t *testing.T, carrier *tcpCarrier, codec *cuventransport.Codec) {
	t.Helper()
	token := bytes.Repeat([]byte{3}, cuventransport.TokenSize)
	tcpSend(t, carrier, codec, cuventransport.Probe, token)
	if kind, payload := tcpReceive(t, carrier, codec); kind != cuventransport.ProbeAck || !bytes.Equal(payload, token) {
		t.Fatalf("relay answered a probe with kind %v", kind)
	}
}

func tcpWireGuardData(value byte) []byte {
	data := bytes.Repeat([]byte{value}, 32)
	copy(data, []byte{4, 0, 0, 0})
	return data
}

func TestTCPCarrierThroughRelay(t *testing.T) {
	relay := tcpStartRelay(t, cuventransport.HTTPS3Options{MaxCoverLevel: 1})
	cache := utls.NewLRUClientSessionCache(4)
	o := relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}, CoverLevel: 2})
	o.sessionCache = cache
	carrier, codec := tcpOpen(t, o)
	if want := (cuventransport.RelayFeatures{Present: true, TCP: true, Takeover: true, CoverLevel: 1, X: cuventransport.RelayExtras{Present: true}}); carrier.relayFeatures() != want {
		t.Fatalf("relay features %+v", carrier.relayFeatures())
	}
	if carrier.kind() != CarrierTCP || carrier.maxEnvelope() != cuventransport.MaxDatagramSize {
		t.Fatal("wrong kind or envelope size")
	}
	if err := carrier.migrate(t.Context(), netpath.Hint{}); !errors.Is(err, netpath.ErrMigrationUnsupported) {
		t.Fatalf("migrate: %v", err)
	}
	tcpProbe(t, carrier, codec)
	tcpSend(t, carrier, codec, cuventransport.Data, tcpWireGuardData(0x44))
	var buf [cuventransport.MaxDatagramSize]byte
	relay.upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, peer, err := relay.upstream.ReadFromUDPAddrPort(buf[:])
	if err != nil || !bytes.Equal(buf[:n], tcpWireGuardData(0x44)) {
		t.Fatalf("relay forwarded %x, %v", buf[:n], err)
	}
	if _, err := relay.upstream.WriteToUDPAddrPort(tcpWireGuardData(0x55), peer); err != nil {
		t.Fatal(err)
	}
	if kind, payload := tcpReceive(t, carrier, codec); kind != cuventransport.Data || !bytes.Equal(payload, tcpWireGuardData(0x55)) {
		t.Fatal("relay did not return upstream data")
	}
	stats := carrier.stats()
	if stats.keyExchange != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %v", stats.keyExchange)
	}
	if stats.bytesReceived == 0 || carrier.packetsReceived() == 0 {
		t.Fatalf("no receive counters: %+v", stats)
	}
	carrier.Close()
	select {
	case <-carrier.done():
	case <-time.After(time.Second):
		t.Fatal("done not closed")
	}
	if _, err := carrier.readPacket(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("readPacket after Close: %v", err)
	}
	if err := carrier.writePacket([]byte{1}); !errors.Is(err, net.ErrClosed) || carrier.writeCover([]byte{1}) {
		t.Fatal("writes accepted after Close")
	}
	// The session cache resumes the TLS session.
	resumed, codec := tcpOpen(t, o)
	if !resumed.tls.ConnectionState().DidResume {
		t.Fatal("second carrier did not resume the TLS session")
	}
	tcpProbe(t, resumed, codec)
	// The pin alone authenticates an IP literal.
	o.serverName, o.authority, o.roots, o.pin, o.sessionCache = "", relay.endpoint.String(), nil, relay.pin, nil
	pinned, codec := tcpOpen(t, o)
	tcpProbe(t, pinned, codec)
}

func TestTCPCarrierRejectedByRelay(t *testing.T) {
	relay := tcpStartRelay(t, cuventransport.HTTPS3Options{})
	o := relay.options(cuventransport.ClientFeatures{})
	o.relayKey = randomSharedKey(t)
	carrier, err := dialTCPCarrier(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	_, err = carrier.authorize(t.Context())
	if !errors.Is(err, ErrRelayRejected) || !errors.Is(err, errTCPCarrierRejected) {
		t.Fatalf("wrong key: %v", err)
	}
	select {
	case <-carrier.done():
	default:
		t.Fatal("rejected carrier not closed")
	}
	o = relay.options(cuventransport.ClientFeatures{})
	o.pin = bytes.Repeat([]byte{1}, sha256.Size)
	if _, err := dialTCPCarrier(t.Context(), o); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

// tcpOldRelay is an HTTPS server that answers the carrier request the way an
// older relay's decoy origin might.
func tcpOldRelay(t *testing.T, handler http.HandlerFunc) tcpDialOptions {
	t.Helper()
	serverTLS, roots, _ := newTLSConfig(t, "relay.test")
	serverTLS.NextProtos = []string{"h2", "http/1.1"}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, TLSConfig: serverTLS, ErrorLog: log.New(io.Discard, "", 0)}
	go server.ServeTLS(listener, "", "")
	t.Cleanup(func() { server.Close() })
	endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
	return tcpDialOptions{
		endpoint: endpoint, authority: "relay.test:443", serverName: "relay.test", roots: roots,
		relayKey: randomSharedKey(t),
	}
}

func TestTCPCarrierOldRelays(t *testing.T) {
	for name, test := range map[string]struct {
		handler http.HandlerFunc
		check   func(error) bool
	}{
		"origin waits for the body": {
			func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) },
			func(err error) bool { return errors.Is(err, errTCPCarrierNoResponse) },
		},
		"404": {
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
			func(err error) bool { return errors.Is(err, errTCPCarrierRejected) },
		},
		"200 without capsules": {
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) },
			func(err error) bool { return errors.Is(err, errTCPCarrierRejected) },
		},
		"busy": {
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
			func(err error) bool { return errors.Is(err, errTCPCarrierBusy) && !errors.Is(err, ErrRelayRejected) },
		},
	} {
		o := tcpOldRelay(t, test.handler)
		carrier, err := dialTCPCarrier(t.Context(), o)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		_, err = carrier.authorize(ctx)
		cancel()
		if !test.check(err) {
			t.Fatalf("%s: %v", name, err)
		}
		select {
		case <-carrier.done():
		default:
			t.Fatalf("%s: carrier not closed", name)
		}
	}
}

// tcpFrames is a minimal HTTP/2 server that answers the carrier request with
// 200 and records every frame and the request's header fields.
type tcpFrames struct {
	mu      sync.Mutex
	kinds   []http2.FrameType
	fields  map[string]string
	data    int
	options tcpDialOptions
}

func tcpStartFrameServer(t *testing.T) *tcpFrames {
	t.Helper()
	serverTLS, roots, _ := newTLSConfig(t, "relay.test")
	serverTLS.NextProtos = []string{"h2"}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	s := &tcpFrames{fields: make(map[string]string)}
	s.options = tcpDialOptions{
		endpoint: listener.Addr().(*net.TCPAddr).AddrPort(), authority: "relay.test:443", serverName: "relay.test",
		roots: roots, relayKey: randomSharedKey(t),
		client: cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{7}, CoverLevel: 1},
	}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
			return
		}
		framer := http2.NewFramer(conn, conn)
		framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.kinds = append(s.kinds, frame.Header().Type)
			s.mu.Unlock()
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					framer.WriteSettingsAck()
				}
			case *http2.PingFrame:
				if !f.IsAck() {
					framer.WritePing(true, f.Data)
				}
			case *http2.MetaHeadersFrame:
				s.mu.Lock()
				for _, field := range f.Fields {
					s.fields[field.Name] = field.Value
				}
				s.mu.Unlock()
				// SETTINGS only now, as a server one RTT away would: the
				// client's first flight must not wait for it.
				framer.WriteSettings()
				var block bytes.Buffer
				encoder := hpack.NewEncoder(&block)
				encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				encoder.WriteField(hpack.HeaderField{Name: "capsule-protocol", Value: "?1"})
				framer.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
			case *http2.DataFrame:
				s.mu.Lock()
				s.data += len(f.Data())
				s.mu.Unlock()
			}
		}
	}()
	return s
}

// The request is shaped as SPEC4 §3.4 says, and an idle carrier that sends
// only keepalive-sized envelopes never sends an HTTP/2 PING, while the
// kernel's segment count still advances with the relay's ACKs (C T3).
func TestTCPCarrierRequestAndIdle(t *testing.T) {
	s := tcpStartFrameServer(t)
	carrier, err := dialTCPCarrier(t.Context(), s.options)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()
	if _, err := carrier.authorize(t.Context()); err != nil {
		t.Fatal(err)
	}
	if carrier.relayFeatures().Present {
		t.Fatal("features reported without a Cuven-Relay header")
	}
	s.mu.Lock()
	fields := s.fields
	first := append([]http2.FrameType(nil), s.kinds[:3]...)
	s.mu.Unlock()
	if first[0] != http2.FrameSettings || first[1] != http2.FrameWindowUpdate || first[2] != http2.FrameHeaders {
		t.Fatalf("first frames %v", first)
	}
	for name, want := range map[string]string{
		":method": "POST", ":scheme": "https", ":authority": "relay.test:443",
		":path": cuventransport.StreamPathForKey(s.options.relayKey), "capsule-protocol": "?1",
		"content-type": "application/octet-stream", "cuven-client": s.options.client.Header(),
	} {
		if fields[name] != want {
			t.Fatalf("%s: %q, want %q", name, fields[name], want)
		}
	}
	if _, ok := fields["user-agent"]; ok {
		t.Fatal("request carries a User-Agent")
	}
	if len(fields["authorization"]) != len("Bearer ")+43 {
		t.Fatalf("authorization %q", fields["authorization"])
	}
	before := carrier.packetsReceived()
	keepalive := bytes.Repeat([]byte{0x77}, 80)
	for range 6 {
		if err := carrier.writePacket(keepalive); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, kind := range s.kinds {
		if kind == http2.FramePing {
			t.Fatal("the carrier sent an HTTP/2 PING")
		}
	}
	if s.data != 6*(len(keepalive)+4) { // Type, two-byte length, context ID.
		t.Fatalf("relay received %d bytes of capsules", s.data)
	}
	if _, ok := readTCPInfo(carrier.tcp); ok && carrier.packetsReceived() <= before {
		t.Fatal("kernel segment count did not advance with the relay's ACKs")
	}
}

// The cover queue holds at most four envelopes and never delays data: cover
// is written only once no data waits (C T12).
func TestTCPCarrierCoverQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	carrier := &tcpCarrier{ctx: ctx, cancel: cancel, queue: sendq.New(tcpDataQueue, tcpCoverQueue), incoming: make(chan []byte, 1), counter: &countingConn{}}
	defer carrier.Close()
	reader, writer := io.Pipe()
	go carrier.writeLoop(writer)
	envelope := func(value byte) []byte { return bytes.Repeat([]byte{value}, 100) }
	if err := carrier.writePacket(envelope(1)); err != nil {
		t.Fatal(err)
	}
	// The writer now blocks on the pipe with the first envelope.
	dataQueued := carrier.queue.DataQueued
	for deadline := time.Now().Add(time.Second); dataQueued() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("writer did not take the first envelope")
		}
	}
	for i := range tcpCoverQueue {
		if !carrier.writeCover(envelope(byte(0xc0 + i))) {
			t.Fatal("cover refused below the queue limit")
		}
	}
	if carrier.writeCover(envelope(0xcf)) || carrier.queue.CoverQueued() != tcpCoverQueue {
		t.Fatal("cover queue holds more than four")
	}
	for value := byte(2); value <= 4; value++ {
		if err := carrier.writePacket(envelope(value)); err != nil {
			t.Fatal(err)
		}
	}
	if !carrier.stats().queued {
		t.Fatal("queued data not reported")
	}
	parser := http3.NewCapsuleParser(reader)
	var scratch [cuventransport.MaxDatagramSize]byte
	var order []byte
	for range 8 {
		packet, err := cuventransport.ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, packet[0])
	}
	if want := []byte{1, 2, 3, 4, 0xc0, 0xc1, 0xc2, 0xc3}; !bytes.Equal(order, want) {
		t.Fatalf("written in order %x, want %x", order, want)
	}
	// Data that arrives while cover waits still goes first: the writer is
	// busy with envelope 6 (nobody reads the pipe) while cover and then data
	// are queued behind it.
	if err := carrier.writePacket(envelope(6)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); dataQueued() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("writer did not take envelope 6")
		}
	}
	if !carrier.writeCover(envelope(0xc4)) {
		t.Fatal("cover refused")
	}
	if err := carrier.writePacket(envelope(5)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []byte{6, 5, 0xc4} {
		packet, err := cuventransport.ReadConnectUDPCapsule(parser, scratch[:])
		if err != nil || packet[0] != want {
			t.Fatalf("got %x, want %x first", packet[0], want)
		}
	}
	carrier.abandon()
	select {
	case <-carrier.done():
		t.Fatal("abandon closed at once")
	case <-time.After(100 * time.Millisecond):
	}
}

// Without kernel counters (no tcp_info, or no TCP socket as here), the
// socket's reads and writes stand in for segments, so a TCP A/B's demand
// floor can be met.
func TestTCPCarrierStatsWithoutKernelCounters(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	ctx, cancel := context.WithCancel(t.Context())
	carrier := &tcpCarrier{ctx: ctx, cancel: cancel, queue: sendq.New(tcpDataQueue, tcpCoverQueue), incoming: make(chan []byte, 1), counter: &countingConn{Conn: near}}
	defer carrier.Close()
	if _, ok := readTCPInfo(carrier.tcp); ok {
		t.Fatal("kernel counters without a TCP socket")
	}
	go func() {
		buf := make([]byte, 100)
		for range 3 {
			if _, err := io.ReadFull(far, buf); err != nil {
				return
			}
		}
		for range 2 {
			if _, err := far.Write(buf[:40]); err != nil {
				return
			}
		}
	}()
	payload := make([]byte, 100)
	for range 3 {
		if _, err := carrier.counter.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if _, err := io.ReadFull(carrier.counter, payload[:40]); err != nil {
			t.Fatal(err)
		}
	}
	s := carrier.stats()
	if s.packetsSent != 3 || s.packetsReceived != 2 || s.bytesSent != 300 || s.bytesReceived != 80 {
		t.Fatalf("stats: %d packets sent, %d received, %d bytes sent, %d received", s.packetsSent, s.packetsReceived, s.bytesSent, s.bytesReceived)
	}
	if n := carrier.packetsReceived(); n != 2 {
		t.Fatalf("packetsReceived %d", n)
	}
}
