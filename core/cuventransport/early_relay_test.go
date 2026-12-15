package cuventransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// serveEarlyRelay runs an HTTPS/3 relay with -early-data on listener until the returned stop is called.
func serveEarlyRelay(t *testing.T, listener *net.UDPConn, cert testCertificate, key []byte, upstream *net.UDPConn,
	counters ...*RelayCounters) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	opts := HTTPS3Options{EarlyData: true}
	if len(counters) > 0 {
		opts.Counters = counters[0]
	}
	go func() {
		done <- ServeHTTPS3Relay(ctx, listener, cert.server, RelayConfig{Key: key, Upstream: socketAddr(upstream)}, opts)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("relay did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// flightRecorder records what a client writes until stopped: its first flight (Initial and 0-RTT packets).
type flightRecorder struct {
	net.PacketConn // an interface: quic-go must write through WriteTo, not the socket's WriteMsgUDP
	mu             sync.Mutex
	stopped        bool
	captured       [][]byte
	// held, when set, holds the client's reads (the relay's handshake answers) until it is closed or 2 s pass, so
	// on loopback the handshake cannot complete before the early request is written (it would then go as 1-RTT).
	held     chan struct{}
	waitOnce sync.Once
}

// release lets the held reads through once the client's send loop has had time to send what was written.
func (r *flightRecorder) release() {
	time.AfterFunc(20*time.Millisecond, func() { close(r.held) })
}

func (r *flightRecorder) ReadFrom(b []byte) (int, net.Addr, error) {
	if r.held != nil {
		r.waitOnce.Do(func() {
			select {
			case <-r.held:
			case <-time.After(2 * time.Second):
			}
		})
	}
	return r.PacketConn.ReadFrom(b)
}

func (r *flightRecorder) WriteTo(b []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	if !r.stopped {
		r.captured = append(r.captured, bytes.Clone(b))
	}
	r.mu.Unlock()
	return r.PacketConn.WriteTo(b, addr)
}

// countZeroRTT counts the 0-RTT packets in a datagram, walking its coalesced long-header packets: quic-go may
// coalesce the first 0-RTT packet into the datagram of the Initial, so the datagram's first byte alone misses it.
func countZeroRTT(d []byte) int {
	n := 0
	for len(d) > 6 && d[0]&0x80 != 0 {
		kind := (d[0] >> 4) & 0x3
		if kind == 1 {
			n++
		}
		b := d[5:]
		for range 2 { // destination and source connection IDs
			if len(b) < 1 || len(b) < 1+int(b[0]) {
				return n
			}
			b = b[1+int(b[0]):]
		}
		if kind == 0 { // Initial: a token
			tokenLen, k, err := quicvarint.Parse(b)
			if err != nil || uint64(len(b)-k) < tokenLen {
				return n
			}
			b = b[k+int(tokenLen):]
		}
		length, k, err := quicvarint.Parse(b)
		if err != nil || uint64(len(b)-k) < length {
			return n
		}
		d = b[k+int(length):]
	}
	return n
}

func (r *flightRecorder) flight() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	return r.captured
}

func earlyClientTLS(cert testCertificate, cache tls.ClientSessionCache) *tls.Config {
	c := cert.client(http3.NextProtoH3)
	c.ClientSessionCache = cache
	return c
}

// awaitClientTicket waits for a ticket other than old (nil: any). A ticket allows early data once.
func awaitClientTicket(t *testing.T, cache tls.ClientSessionCache, old *tls.ClientSessionState) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s, ok := cache.Get("relay.test"); ok && s != nil && s != old {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no session ticket")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// earlyRequest sends an early CONNECT-UDP request with nonce and a probe capsule on h3 (both 0-RTT data while the
// handshake is running) and returns the stream, the answer's status and the early codec.
func earlyRequest(t *testing.T, conn *quic.Conn, h3 *http3.ClientConn, key []byte, nonce [EarlyNonceSize]byte, extra ...[]byte) (*http3.RequestStream, int, *Codec) {
	return earlyRequestProbe(t, conn, h3, key, nonce, true, extra...)
}

// earlyRequestProbe is earlyRequest, without the probe capsule when !probe.
func earlyRequestProbe(t *testing.T, conn *quic.Conn, h3 *http3.ClientConn, key []byte, nonce [EarlyNonceSize]byte, probe bool, extra ...[]byte) (*http3.RequestStream, int, *Codec) {
	t.Helper()
	return earlyRequestWritten(t, conn, h3, key, nonce, probe, nil, extra...)
}

// earlyRequestWritten is earlyRequestProbe, calling written (when set) once the request and capsules are written.
func earlyRequestWritten(t *testing.T, conn *quic.Conn, h3 *http3.ClientConn, key []byte, nonce [EarlyNonceSize]byte, probe bool,
	written func(), extra ...[]byte) (*http3.RequestStream, int, *Codec) {
	t.Helper()
	stream, err := h3.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := HTTPS3EarlyAuthorization(key, nonce, "")
	if err != nil {
		t.Fatal(err)
	}
	codec, err := NewHTTPS3EarlyCodec(key, nonce, stream.StreamID())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: ConnectUDPProtocol,
		Header: http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization}},
		URL:    &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)},
	}); err != nil {
		t.Fatal(err)
	}
	var envelopes [][]byte
	if probe {
		sealed, err := codec.Seal(ClientToServer, Probe, bytes.Repeat([]byte{5}, TokenSize))
		if err != nil {
			t.Fatal(err)
		}
		envelopes = append(envelopes, sealed)
	}
	for _, data := range extra { // e.g. a coalesced WireGuard initiation in the 0-RTT flight
		envelope, err := codec.Seal(ClientToServer, Data, data)
		if err != nil {
			t.Fatal(err)
		}
		envelopes = append(envelopes, envelope)
	}
	for _, envelope := range envelopes {
		capsule := quicvarint.Append(quicvarint.Append(nil, uint64(datagramCapsule)), uint64(1+len(envelope)))
		capsule = append(append(capsule, 0), envelope...)
		if _, err := stream.Write(capsule); err != nil {
			t.Fatal(err)
		}
	}
	if written != nil {
		written()
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode == http.StatusOK {
		// As the client does (wg's sendEarly): the answer comes with the handshake's keys, and from then on the
		// session's envelopes use the exporter-bound codec; the relay may already seal the probe's answer with it.
		<-conn.HandshakeComplete()
		session, err := NewHTTPS3CodecSession(key, TLSSessionFromQUIC(conn.ConnectionState()), stream.StreamID())
		if err != nil {
			t.Fatal(err)
		}
		if err := codec.Upgrade(session); err != nil {
			t.Fatal(err)
		}
	}
	return stream, response.StatusCode, codec
}

// dialEarly dials with 0-RTT from socket, which may record the first flight.
func dialEarly(t *testing.T, socket net.PacketConn, addr net.Addr, tlsConf *tls.Config) (*quic.Conn, *http3.ClientConn) {
	t.Helper()
	transport := &quic.Transport{Conn: socket}
	t.Cleanup(func() { transport.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := transport.DialEarly(ctx, addr, tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	remembered := &http3.Settings{EnableDatagrams: true, EnableExtendedConnect: true}
	return conn, (&http3.Transport{EnableDatagrams: true, RememberedSettings: remembered}).NewClientConn(conn)
}

// replayFlight sends a recorded first flight to addr from socket.
func replayFlight(t *testing.T, socket *net.UDPConn, addr *net.UDPAddr, flight [][]byte) {
	t.Helper()
	for _, datagram := range flight {
		if _, err := socket.WriteToUDP(datagram, addr); err != nil {
			t.Fatal(err)
		}
	}
}

// REL-1b's replay cell (DESIGN19 §2.6 gate b): an honest client's 0-RTT first flight (ClientHello, the early
// CONNECT-UDP request, its probe and a WireGuard initiation), captured off the wire and replayed, creates no session and forwards nothing:
// from the client's own address and from another, before and after a relay restart. The honest session itself
// forwards (the baseline). A replay sends the 0-RTT packets of a ticket already used for early data, so the relay
// resumes it without 0-RTT and drops them; the nonce cache is the second line, tested below.
func TestEarlyReplayCell(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	stop := serveEarlyRelay(t, listener, cert, key, upstream)

	// A cold connection gets a ticket.
	cache := tls.NewLRUClientSessionCache(4)
	{
		f := &https3Fixture{cert: cert, addr: relayAddr}
		socket := localSocket(t)
		transport := &quic.Transport{Conn: socket}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, f.addr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
		transport.Close()
	}

	// The honest early session, its first flight recorded.
	sessions := earlySessions.Load()
	clientSocket := localSocket(t)
	clientAddr := clientSocket.LocalAddr().(*net.UDPAddr)
	recorder := &flightRecorder{PacketConn: clientSocket, held: make(chan struct{})}
	conn, h3 := dialEarly(t, recorder, relayAddr, earlyClientTLS(cert, cache))
	if !conn.ConnectionState().Offered0RTT {
		t.Fatal("no 0-RTT keys")
	}
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	// The flight carries a WireGuard initiation besides the probe, as coalescing (REL-1a) would put it there.
	initiation := make([]byte, 148)
	initiation[0] = 1
	stream, status, codec := earlyRequestWritten(t, conn, h3, key, nonce, true, recorder.release, initiation)
	flight := recorder.flight()
	zeroRTT := 0
	for _, d := range flight {
		zeroRTT += countZeroRTT(d)
	}
	if zeroRTT == 0 {
		t.Fatal("the recorded first flight has no 0-RTT packet: the request, probe and initiation did not travel early")
	}
	if status != http.StatusOK || !conn.ConnectionState().Used0RTT {
		t.Fatalf("early request: HTTP %d, used 0-RTT %v", status, conn.ConnectionState().Used0RTT)
	}
	if kind, _ := receiveEnvelope(t, stream, codec); kind != ProbeAck {
		t.Fatalf("relay answered the early probe with kind %v", kind)
	}
	if got := readPacket(t, upstream); !bytes.Equal(got, initiation) {
		t.Fatal("the honest early session did not forward its initiation")
	}
	data := wireGuardData(0x44)
	envelope, err := codec.Seal(ClientToServer, Data, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := SendConnectUDP(stream, envelope); err != nil {
		t.Fatal(err)
	}
	if got := readPacket(t, upstream); !bytes.Equal(got, data) {
		t.Fatal("the honest early session forwarded different data")
	}
	if n := earlySessions.Load() - sessions; n != 1 {
		t.Fatalf("the honest early request started %d sessions", n)
	}
	// The client goes away; its address is free for the replay. The relay forgets a closed connection's IDs after
	// three PTOs (well under a second here); until then it drops a replay as a late packet of that connection, so
	// an attacker waits, and so does the cell.
	conn.CloseWithError(0, "")
	clientSocket.Close()
	time.Sleep(1500 * time.Millisecond)

	replayFrom := func(phase string) {
		t.Helper()
		before := earlySessions.Load()
		same, err := net.ListenUDP("udp4", clientAddr)
		if err != nil {
			t.Fatalf("%s: rebinding the client's address: %v", phase, err)
		}
		defer same.Close()
		other := localSocket(t)
		for range 3 {
			replayFlight(t, same, relayAddr, flight)
			replayFlight(t, other, relayAddr, flight)
		}
		time.Sleep(500 * time.Millisecond)
		expectSilence(t, upstream, phase+": a replay forwarded a packet")
		if n := earlySessions.Load() - before; n != 0 {
			t.Fatalf("%s: replays started %d sessions", phase, n)
		}
	}
	replayFrom("before a restart")

	// A restart: a new relay process on the same address, with the same key and certificate.
	stop()
	restarted, err := net.ListenUDP("udp4", relayAddr)
	if err != nil {
		t.Fatalf("rebinding the relay's address: %v", err)
	}
	t.Cleanup(func() { restarted.Close() })
	serveEarlyRelay(t, restarted, cert, key, upstream)
	replayFrom("after a restart")
}

// A nonce is admitted once: an early request that repeats one, on another connection with another ticket, is
// answered 425 and starts nothing; the client can then redo its request in 1-RTT on the same connection.
func TestEarlyNonceOnce(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	counters := &RelayCounters{}
	serveEarlyRelay(t, listener, cert, key, upstream, counters)
	cache := tls.NewLRUClientSessionCache(4)
	f := &https3Fixture{cert: cert, addr: relayAddr}
	{
		socket := localSocket(t)
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, f.addr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
	}
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	for i, want := range []int{http.StatusOK, http.StatusTooEarly} {
		sessions, tooEarly := earlySessions.Load(), earlyTooEarly.Load()
		used, _ := cache.Get("relay.test")
		conn, h3 := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
		if !conn.ConnectionState().Offered0RTT {
			t.Fatalf("connection %d: no 0-RTT keys", i)
		}
		// No probe capsule on the 425 leg: the 425's STOP_SENDING can race its write (fix-check 2 flake).
		_, status, _ := earlyRequestProbe(t, conn, h3, key, nonce, want == http.StatusOK)
		if status != want || !conn.ConnectionState().Used0RTT {
			t.Fatalf("connection %d: HTTP %d (want %d), used 0-RTT %v", i, status, want, conn.ConnectionState().Used0RTT)
		}
		if want == http.StatusTooEarly {
			if earlySessions.Load() != sessions || earlyTooEarly.Load() != tooEarly+1 {
				t.Fatal("a repeated nonce started a session or was not counted")
			}
			// A repeated early flight on a fresh connection (what a captured flight's replay can do) is descriptive
			// only: carrier_too_early, never carrier_refused, the A/B's decision metric (R2).
			if counters.CarrierRefused.Load() != 0 || counters.CarrierTooEarly.Load() != 1 {
				t.Fatalf("the 425: carrier_refused %d (want 0), carrier_too_early %d (want 1)",
					counters.CarrierRefused.Load(), counters.CarrierTooEarly.Load())
			}
			// The 1-RTT redo on the same connection.
			stream, codec := authorize(t, &h3Client{conn: conn, http: h3}, key)
			exchangeProbe(t, stream, codec)
		}
		awaitClientTicket(t, cache, used)
		conn.CloseWithError(0, "")
	}
}

// The early form is refused (the decoy) on a connection without accepted 0-RTT, so it never bypasses the
// exporter-bound 1-RTT form.
func TestEarlyFormNeeds0RTT(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startHTTPS3Relay(t, RelayConfig{Key: key}, HTTPS3Options{EarlyData: true})
	client := newH3Client(t, f.mustDial(t))
	authorization, err := HTTPS3EarlyAuthorization(key, [EarlyNonceSize]byte{1}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, status := connectUDP(t, client, ConnectUDPPathForKey(key), authorization); status != http.StatusNotFound {
		t.Fatalf("the early form on a 1-RTT connection got HTTP %d", status)
	}
}

func TestOnceCache(t *testing.T) {
	c := newOnceCache[int](3)
	now := time.Now()
	for i := range 3 {
		if !c.admit(i, now) {
			t.Fatalf("%d refused", i)
		}
	}
	if c.admit(1, now) {
		t.Fatal("a repeat admitted")
	}
	if c.admit(9, now) {
		t.Fatal("a full cache admitted a new key")
	}
	if c.admit(1, now.Add(earlyWindow+time.Second)) {
		t.Fatal("an entry left after one ticket window: entries live 2 x earlyWindow")
	}
	later := now.Add(earlyCacheLifetime + time.Second)
	if !c.admit(9, later) || !c.admit(1, later) {
		t.Fatal("expired entries did not leave")
	}
	if c.admit(9, later) {
		t.Fatal("a repeat admitted after expiry of others")
	}
}

// A cache grows with its entries (rome-relaycost), across a wrapped ring, to its bound and no further; entries still
// leave oldest first and repeats are still refused.
func TestOnceCacheGrows(t *testing.T) {
	const size = 1000
	c := newOnceCache[int](size)
	if len(c.ring) > onceCacheStart {
		t.Fatalf("a new cache holds a ring of %d", len(c.ring))
	}
	now := time.Now()
	// Wrap the small ring first: 40 in, the oldest 30 expire, then fill to the bound.
	for i := range 40 {
		if !c.admit(i, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("%d refused", i)
		}
	}
	later := now.Add(earlyCacheLifetime + 30*time.Second)
	for i := 40; i < 40+size-10; i++ {
		if !c.admit(i, later) {
			t.Fatalf("%d refused with %d kept", i, c.n)
		}
	}
	if c.n != size || len(c.ring) != size {
		t.Fatalf("%d kept in a ring of %d; want %d in %d", c.n, len(c.ring), size, size)
	}
	if c.admit(-1, later) {
		t.Fatal("a full cache admitted a new key")
	}
	for _, k := range []int{35, 39, 40, 500, 40 + size - 11} {
		if c.admit(k, later) {
			t.Fatalf("a kept key %d admitted again", k)
		}
	}
	// Once the oldest kept entries (30..39) expire, their places take new keys; those admitted later stay.
	t2 := now.Add(39*time.Second + earlyCacheLifetime + time.Second)
	if !c.admit(5, t2) || !c.admit(-2, t2) {
		t.Fatal("expired entries did not leave oldest first")
	}
	if c.admit(40, t2) {
		t.Fatal("an entry newer than the expired ones left")
	}
}

func TestEarlyTicketAdmission(t *testing.T) {
	e := newEarlyData()
	mono := e.start.Add(time.Hour) // monotonic, as time.Now is
	e.now = func() time.Time { return mono }
	clock := e.clock()
	ticket := func(at time.Time, id byte) (time.Time, [16]byte) {
		return at.Truncate(time.Second), [16]byte{id}
	}
	if !e.admitTicketAt(ticket(clock.Add(-time.Minute), 1)) {
		t.Fatal("a fresh ticket refused")
	}
	if e.admitTicketAt(ticket(clock.Add(-time.Minute), 1)) {
		t.Fatal("a ticket admitted twice")
	}
	if e.admitTicketAt(ticket(clock.Add(-earlyWindow-time.Second), 2)) {
		t.Fatal("an old ticket admitted")
	}
	if e.admitTicketAt(ticket(clock.Add(time.Minute), 3)) {
		t.Fatal("a ticket from the future admitted")
	}
	if e.admitTicketAt(ticket(clock.Add(-15*time.Minute), 4)) {
		t.Fatal("a 15-minute-old ticket admitted")
	}
	// The ticket's issue time is TLS's createdAt, written with the relay's clock (start plus monotonic time), so a
	// wall-clock step cannot make an old ticket look young; no stamp is added to the ticket.
	cfg := &tls.Config{}
	if err := e.configure(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Time == nil || !cfg.Time().Equal(e.clock()) {
		t.Fatal("tickets are not issued with the relay's monotonic clock")
	}
	ss := &tls.SessionState{}
	if _, err := cfg.WrapSession(tls.ConnectionState{}, ss); err != nil {
		t.Fatal(err)
	}
	if len(ss.Extra) != 0 {
		t.Fatalf("the ticket carries %d extra entries (a stamp makes 0-RTT relays' tickets longer)", len(ss.Extra))
	}
	// The single-use ID is a hash of the sealed ticket: two tickets, two IDs; the same ticket, the same ID.
	got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil || got.Time == nil || !got.Time().Equal(e.clock()) {
		t.Fatal("a per-connection configuration does not use the relay's clock")
	}
}

// A configuration that GetConfigForClient returns for a connection carries the ticket hooks too.
func TestEarlyConfigForClientHooks(t *testing.T) {
	e := newEarlyData()
	inner := &tls.Config{}
	cfg := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return inner, nil }}
	if err := e.configure(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil || got == nil || got.WrapSession == nil || got.UnwrapSession == nil || got == inner {
		t.Fatalf("per-connection configuration %v (hooks %v %v), %v", got, got != nil && got.WrapSession != nil,
			got != nil && got.UnwrapSession != nil, err)
	}
	if inner.WrapSession != nil {
		t.Fatal("the hook changed the caller's configuration")
	}
}

// An early session moves to the exporter-bound codec once the handshake completes: the relay forwards an envelope
// sealed with NewHTTPS3CodecSession, and after it refuses the early key (REL-1b; the lead's requirement 3).
func TestEarlySessionUpgrades(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	serveEarlyRelay(t, listener, cert, key, upstream)
	cache := tls.NewLRUClientSessionCache(4)
	{
		f := &https3Fixture{cert: cert, addr: relayAddr}
		socket := localSocket(t)
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, f.addr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
	}
	conn, h3 := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	stream, status, upgraded := earlyRequest(t, conn, h3, key, nonce)
	if status != http.StatusOK || !conn.ConnectionState().Used0RTT {
		t.Fatalf("early request: HTTP %d", status)
	}
	if kind, _ := receiveEnvelope(t, stream, upgraded); kind != ProbeAck {
		t.Fatalf("probe answered with kind %v", kind)
	}
	session, err := NewHTTPS3CodecSession(key, TLSSessionFromQUIC(conn.ConnectionState()), stream.StreamID())
	if err != nil {
		t.Fatal(err)
	}
	early, err := NewHTTPS3EarlyCodec(key, nonce, stream.StreamID()) // the early key alone, never upgraded
	if err != nil {
		t.Fatal(err)
	}
	send := func(c *Codec, data []byte) {
		t.Helper()
		envelope, err := c.Seal(ClientToServer, Data, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := SendConnectUDP(stream, envelope); err != nil {
			t.Fatal(err)
		}
	}
	// No wait: the client's first envelope under the session key may reach the relay before its upgrading goroutine
	// runs; the codec then upgrades as it opens it (the lazy upgrade).
	send(session, wireGuardData(0x51))
	got, peer := read(t, upstream)
	if !bytes.Equal(got, wireGuardData(0x51)) {
		t.Fatal("the relay did not forward an envelope under the exporter-bound key")
	}
	send(early, wireGuardData(0x52))
	expectSilence(t, upstream, "the relay forwarded an early-key envelope after the client moved to the session key")
	// The relay seals with the session key too: the early key alone cannot open its envelopes.
	write(t, upstream, peer, wireGuardData(0x53))
	if kind, payload := receiveEnvelope(t, stream, session); kind != Data || !bytes.Equal(payload, wireGuardData(0x53)) {
		t.Fatal("the relay's envelope did not open under the session key")
	}
}

// finishHolder holds the client's Handshake and 1-RTT packets (its Finished and anything after it) until released,
// so the relay's handshake cannot complete; Initial and 0-RTT packets pass.
type finishHolder struct {
	net.PacketConn
	mu       sync.Mutex
	released bool
	held     [][]byte
	to       net.Addr
}

// onlyInitialOr0RTT reports whether a datagram's coalesced packets are all Initial or 0-RTT long-header packets.
func onlyInitialOr0RTT(b []byte) bool {
	for len(b) > 0 {
		if b[0]&0x80 == 0 {
			return false // a short header (1-RTT) packet
		}
		longType := (b[0] & 0x30) >> 4
		if longType != 0 && longType != 1 {
			return false // Handshake or Retry
		}
		off := 5 // first byte, version
		if len(b) < off+1 {
			return false
		}
		off += 1 + int(b[off]) // DCID
		if len(b) < off+1 {
			return false
		}
		off += 1 + int(b[off]) // SCID
		if longType == 0 {     // Initial: token
			tokenLen, n, err := quicvarint.Parse(b[off:])
			if err != nil {
				return false
			}
			off += n + int(tokenLen)
		}
		length, n, err := quicvarint.Parse(b[off:])
		if err != nil || off+n+int(length) > len(b) {
			return false
		}
		b = b[off+n+int(length):]
	}
	return true
}

func (h *finishHolder) WriteTo(b []byte, addr net.Addr) (int, error) {
	if onlyInitialOr0RTT(b) {
		return h.PacketConn.WriteTo(b, addr)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.released {
		return h.PacketConn.WriteTo(b, addr)
	}
	h.held, h.to = append(h.held, bytes.Clone(b)), addr
	return len(b), nil
}

func (h *finishHolder) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.released = true
	for _, b := range h.held {
		_, _ = h.PacketConn.WriteTo(b, h.to)
	}
}

// Before its handshake completes, an early session answers the probe but forwards nothing to WireGuard: the
// initiation in the 0-RTT flight waits for the handshake (R4's review).
func TestEarlyHoldsUntilHandshake(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	counters := &RelayCounters{}
	serveEarlyRelay(t, listener, cert, key, upstream, counters)
	cache := tls.NewLRUClientSessionCache(4)
	{
		f := &https3Fixture{cert: cert, addr: relayAddr}
		socket := localSocket(t)
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, f.addr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
	}
	holder := &finishHolder{PacketConn: localSocket(t)}
	conn, h3 := dialEarly(t, holder, relayAddr, earlyClientTLS(cert, cache))
	initiation := make([]byte, 148)
	initiation[0] = 1
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	done := make(chan struct{})
	go func() {
		defer close(done)
		stream, status, codec := earlyRequest(t, conn, h3, key, nonce, initiation)
		if status != http.StatusOK {
			t.Errorf("HTTP %d", status)
			return
		}
		if kind, _ := receiveEnvelope(t, stream, codec); kind != ProbeAck {
			t.Errorf("probe answered with kind %v", kind)
		}
	}()
	expectSilence(t, upstream, "the relay forwarded 0-RTT data before its handshake completed")
	time.Sleep(200 * time.Millisecond)
	expectSilence(t, upstream, "the relay forwarded 0-RTT data before its handshake completed")
	sessions := counters.CarrierSessions.Load() // only the ticket-getting 1-RTT session so far
	holder.release()
	if got := readPacket(t, upstream); !bytes.Equal(got, initiation) {
		t.Fatal("the held initiation was not forwarded after the handshake")
	}
	<-done
	// carrier_sessions counts the early session only once its handshake completed.
	if sessions != 1 {
		t.Fatalf("carrier_sessions %d while the early handshake was held, want 1 (the 1-RTT session)", sessions)
	}
	deadline := time.Now().Add(2 * time.Second)
	for counters.CarrierSessions.Load() != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := counters.CarrierSessions.Load(); got != 2 {
		t.Fatalf("carrier_sessions %d after the handshake, want 2", got)
	}
}

// A full single-use ticket set admits (counted) rather than turning 0-RTT off for everyone; the previous ticket key
// is dropped after two rotation intervals.
func TestEarlyTicketSetFullAndRotation(t *testing.T) {
	e := newEarlyData()
	clock := e.start.Add(time.Hour)
	e.now = func() time.Time { return clock }
	stamp := func(id byte) (time.Time, [16]byte) { return e.clock().Truncate(time.Second), [16]byte{id} }
	e.tickets = newOnceCache[[16]byte](2)
	e.admitTicketAt(stamp(1))
	e.admitTicketAt(stamp(2))
	full := earlyTicketCacheFull.Load()
	if !e.admitTicketAt(stamp(3)) || earlyTicketCacheFull.Load() != full+1 {
		t.Fatal("a full ticket set refused early data or did not count it")
	}
	if e.admitTicketAt(stamp(1)) {
		t.Fatal("a ticket in the set admitted twice")
	}
	cfg := &tls.Config{}
	if err := e.rotate(cfg); err != nil {
		t.Fatal(err)
	}
	first := e.keys[0]
	clock = clock.Add(ticketKeyRotation + time.Second)
	_ = e.rotate(cfg)
	if len(e.keys) != 2 || e.keys[1] != first {
		t.Fatal("the previous key was not kept for one interval")
	}
	clock = clock.Add(2*ticketKeyRotation + time.Second)
	_ = e.rotate(cfg)
	if len(e.keys) != 1 {
		t.Fatal("a key older than two rotation intervals was kept")
	}
	// An idle relay: no ticket issued, only resumptions. Unwrapping rotates too, so a key never outlives two
	// intervals just because nothing was issued.
	cfg2 := &tls.Config{}
	if err := e.configure(cfg2); err != nil {
		t.Fatal(err)
	}
	stale := e.keys[0]
	clock = clock.Add(2*ticketKeyRotation + time.Second)
	_, _ = cfg2.UnwrapSession([]byte("not a ticket"), tls.ConnectionState{})
	if len(e.keys) != 1 || e.keys[0] == stale {
		t.Fatal("unwrapping on an idle relay did not rotate the ticket keys (the old key would still decrypt)")
	}
}

// A resumption that offers no early data (a 1-RTT dial) burns no ticket ID: the same ticket still carries 0-RTT
// afterwards.
func TestEarlyTicketNotBurntWithoutEarlyData(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	serveEarlyRelay(t, listener, cert, key, upstream)
	cache := tls.NewLRUClientSessionCache(4)
	dial := func() *quic.Conn {
		t.Helper()
		transport := &quic.Transport{Conn: localSocket(t)}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := transport.Dial(ctx, relayAddr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	cold := dial()
	awaitClientTicket(t, cache, nil)
	ticket, _ := cache.Get("relay.test")
	// A copy: the client marks the cached state as not allowing early data when it resumes without it.
	identity, state, err := ticket.ResumptionState()
	if err != nil || state == nil || !state.EarlyData {
		t.Fatalf("the ticket allows no early data: %v", err)
	}
	raw, err := state.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cold.CloseWithError(0, "")
	plain := dial() // a 1-RTT resumption with the ticket
	if !plain.ConnectionState().TLS.DidResume {
		t.Fatal("no resumption")
	}
	awaitClientTicket(t, cache, ticket)
	plain.CloseWithError(0, "")
	copied, err := tls.ParseSessionState(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := tls.NewResumptionState(identity, copied)
	if err != nil {
		t.Fatal(err)
	}
	cache.Put("relay.test", again) // the same ticket again, now with 0-RTT
	conn, _ := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
	if !conn.ConnectionState().Offered0RTT {
		t.Fatal("no 0-RTT keys")
	}
	select {
	case <-conn.HandshakeComplete():
	case <-time.After(3 * time.Second):
		t.Fatal("no handshake")
	}
	if !conn.ConnectionState().Used0RTT {
		t.Fatal("a plain resumption burnt the ticket: 0-RTT refused afterwards")
	}
}

// R4: a 0-RTT flight whose first envelope is Data (a WireGuard initiation, no probe) gets no exception: before the
// handshake completes nothing of it reaches WireGuard.
func TestEarlyGateFirstEnvelopeData(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	serveEarlyRelay(t, listener, cert, key, upstream)
	cache := tls.NewLRUClientSessionCache(4)
	{
		f := &https3Fixture{cert: cert, addr: relayAddr}
		socket := localSocket(t)
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, f.addr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
	}
	holder := &finishHolder{PacketConn: localSocket(t)}
	conn, h3 := dialEarly(t, holder, relayAddr, earlyClientTLS(cert, cache))
	initiation := make([]byte, 148)
	initiation[0] = 1
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, status, _ := earlyRequestProbe(t, conn, h3, key, nonce, false, initiation); status != http.StatusOK {
			t.Errorf("HTTP %d", status)
		}
	}()
	expectSilence(t, upstream, "a first Data envelope reached WireGuard before the handshake")
	time.Sleep(200 * time.Millisecond)
	expectSilence(t, upstream, "a first Data envelope reached WireGuard before the handshake")
	holder.release()
	if got := readPacket(t, upstream); !bytes.Equal(got, initiation) {
		t.Fatal("the held Data envelope was not forwarded after the handshake")
	}
	<-done
}

// TestEarlyPromotionDoesNotEvict (R4): promotion for an early request (before the handshake has validated the
// client's address) never evicts another connection; with no room it fails without closing anything, and is not
// final: the promotion after the handshake may evict as usual.
func TestEarlyPromotionDoesNotEvict(t *testing.T) {
	setPreAuthEvictAfter(t, time.Second)
	a := newHTTPS3Admission(64+preAuthBudget, 1) // one per IP: four fill a /24
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	evicted := make(map[*https3Slot]bool)
	for i := 2; i <= 5; i++ {
		slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, byte(i)), Port: 1}, AddrVerified: true})
		if err != nil {
			t.Fatal(err)
		}
		slot := slotCtx.Value(https3SlotKey{}).(*https3Slot)
		if !slot.serve(nil, time.Now().Add(-time.Minute), func() { evicted[slot] = true }, true) {
			t.Fatal("served connection refused")
		}
	}
	// An unvalidated connection from the same /24 (pending until promoted).
	slotCtx, err := a.connContext(ctx, &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1}})
	if err != nil {
		t.Fatal(err)
	}
	early := slotCtx.Value(https3SlotKey{}).(*https3Slot)
	if early.serve(nil, time.Now(), func() {}, false) {
		t.Fatal("an early promotion found room in a full /24")
	}
	if len(evicted) != 0 || early.released {
		t.Fatalf("an early promotion evicted %d connections (released itself: %v)", len(evicted), early.released)
	}
	if !early.serve(nil, time.Now(), func() {}, true) || len(evicted) != 1 {
		t.Fatalf("the promotion after the handshake: evicted %d", len(evicted))
	}
}

// TestEarlyDoesNotEvict (R4), end to end: an early request whose network has no room without evicting is answered
// 425; the client's 1-RTT redo then succeeds (the promotion after the handshake evicts as usual).
func TestEarlyDoesNotEvict(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr().(*net.UDPAddr)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	counters := &RelayCounters{}
	go func() {
		// One connection per IP, so four fill the loopback /24 (prefixConnectionFactor).
		done <- ServeHTTPS3Relay(ctx, listener, cert.server, RelayConfig{Key: key, Upstream: socketAddr(upstream)},
			HTTPS3Options{EarlyData: true, MaxConnectionsPerIP: 1, Counters: counters})
	}()
	t.Cleanup(func() { cancel(); <-done })

	// A cold connection gets a ticket, then goes.
	cache := tls.NewLRUClientSessionCache(4)
	{
		transport := &quic.Transport{Conn: localSocket(t)}
		dialCtx, dialCancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(dialCtx, relayAddr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		dialCancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
		transport.Close()
	}
	time.Sleep(time.Second) // the relay releases the cold connection's slot

	// Four validated, unauthorized connections from other addresses in the same /24, old enough to be evicted.
	var visitors []*quic.Conn
	for i := 2; i <= 5; i++ {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, byte(i))})
		if err != nil {
			t.Skipf("no loopback address 127.0.0.%d: %v", i, err)
		}
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { transport.Close() })
		dialCtx, dialCancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(dialCtx, relayAddr, cert.client(http3.NextProtoH3), &quic.Config{EnableDatagrams: true})
		dialCancel()
		if err != nil {
			t.Fatalf("visitor %d: %v", i, err)
		}
		visitors = append(visitors, conn)
	}
	time.Sleep(2 * preAuthEvictAfter)

	// The client's reads are held until its request is written (as TestEarlyReplayCell's), so on loopback the
	// handshake cannot complete, and its promotion run, before the early request (a 200 under load otherwise).
	recorder := &flightRecorder{PacketConn: localSocket(t), held: make(chan struct{})}
	conn, h3 := dialEarly(t, recorder, relayAddr, earlyClientTLS(cert, cache))
	if !conn.ConnectionState().Offered0RTT {
		t.Fatal("no 0-RTT keys")
	}
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	if _, status, _ := earlyRequestWritten(t, conn, h3, key, nonce, true, recorder.release); status != http.StatusTooEarly {
		t.Fatalf("an early request with no room got HTTP %d, want 425", status)
	}
	// The no-room 425 is descriptive, as the repeated nonce's (R2): carrier_too_early, not carrier_refused.
	if counters.CarrierRefused.Load() != 0 || counters.CarrierTooEarly.Load() != 1 {
		t.Fatalf("the no-room 425: carrier_refused %d (want 0), carrier_too_early %d (want 1)",
			counters.CarrierRefused.Load(), counters.CarrierTooEarly.Load())
	}
	// The 1-RTT redo, after the handshake (whose promotion may evict: on loopback it follows within microseconds,
	// so the early path's own non-eviction is pinned by TestEarlyPromotionDoesNotEvict).
	<-conn.HandshakeComplete()
	authorization, err := HTTPS3Authorization(key, conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, status := connectUDP(t, &h3Client{conn: conn, http: h3}, ConnectUDPPathForKey(key), authorization); status != http.StatusOK {
		t.Fatalf("the 1-RTT redo got HTTP %d", status)
	}
	time.Sleep(100 * time.Millisecond)
	evicted := 0
	for _, v := range visitors {
		if v.Context().Err() != nil {
			evicted++
		}
	}
	if evicted != 1 {
		t.Fatalf("the 1-RTT redo evicted %d visitors, want 1", evicted)
	}
}
