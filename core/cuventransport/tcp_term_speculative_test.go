package cuventransport

import (
	"bufio"
	"bytes"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// spcRelay starts a relay offering trm, and spc when speculative, whose egress allows loopback.
func spcRelay(t *testing.T, key []byte, speculative bool) *https3Fixture {
	t.Helper()
	offer := NegSetOf(NegTrm)
	if speculative {
		offer = offer.With(NegSpc)
	}
	return startHTTPS3Relay(t, RelayConfig{Key: key, EgressAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Negotiation: Negotiation{Offer: offer}}, HTTPS3Options{Counters: &RelayCounters{}})
}

// speculativeConnect sends a speculative CONNECT (SpeculativeHeader = path) without reading its answer.
func speculativeConnect(t *testing.T, client *h3Client, destination, authorization, path string) *http3.RequestStream {
	t.Helper()
	stream, err := client.http.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Authorization": {authorization}}
	if path != "" {
		header.Set(SpeculativeHeader, path)
	}
	if err := stream.SendRequestHeader(&http.Request{Method: http.MethodConnect, Header: header, Host: destination,
		URL: &url.URL{Host: destination}}); err != nil {
		t.Fatal(err)
	}
	return stream
}

func bearerOf(t *testing.T, client *h3Client, key []byte) string {
	t.Helper()
	authorization, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	return authorization
}

func status(t *testing.T, stream *http3.RequestStream) int {
	t.Helper()
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode
}

func echoes(t *testing.T, stream *http3.RequestStream) {
	t.Helper()
	if _, err := stream.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stream).ReadString('\n'); err != nil || line != "hello\n" {
		t.Fatalf("echo: %q %v", line, err)
	}
}

// hookVerified makes speculativeTestHook report each verified speculative stream on the returned channel.
func hookVerified(t *testing.T) <-chan struct{} {
	t.Helper()
	verified := make(chan struct{}, 8)
	hook := func() {
		select {
		case verified <- struct{}{}:
		default: // a late handler after the test: never block it
		}
	}
	speculativeTestHook.Store(&hook)
	t.Cleanup(func() { speculativeTestHook.Store(nil) })
	return verified
}

// TestSpeculativeStreamBeforeItsSession: the race the speculative first flight creates, forced the hard way: the
// CONNECT stream reaches its handler, verifies and waits before the connection's CONNECT-UDP request even exists.
// It is served once that request stored the session, with the app's bytes that followed the request.
func TestSpeculativeStreamBeforeItsSession(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := spcRelay(t, key, true)
	verified := hookVerified(t)
	client := newH3Client(t, f.mustDial(t))
	echo := echoServer(t)
	before := SpeculativeServed()
	stream := speculativeConnect(t, client, echo, bearerOf(t, client, key), ConnectUDPPathForKey(key))
	// The app's first bytes follow the request at once, as with the optimistic open.
	if _, err := stream.Write([]byte("early\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-verified:
	case <-time.After(5 * time.Second):
		t.Fatal("the speculative stream never verified")
	}
	_, granted := trmSession(t, client, key, NegSetOf(NegTrm, NegSpc))
	if !granted {
		t.Fatal("trm not granted")
	}
	if got := status(t, stream); got != http.StatusOK {
		t.Fatalf("speculative CONNECT: %d, want 200", got)
	}
	if line, err := bufio.NewReader(stream).ReadString('\n'); err != nil || line != "early\n" {
		t.Fatalf("early bytes: %q %v", line, err)
	}
	if SpeculativeServed() != before+1 {
		t.Fatalf("SpeculativeServed %d, want %d", SpeculativeServed(), before+1)
	}
}

// TestSpeculativeStreamAfterItsSession: the race the other way: the session exists when the stream arrives, and the
// stream is an ordinary TCP-TERM stream (its extra header changes nothing, and nothing waits).
func TestSpeculativeStreamAfterItsSession(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := spcRelay(t, key, true)
	verified := hookVerified(t)
	client := newH3Client(t, f.mustDial(t))
	authorization, granted := trmSession(t, client, key, NegSetOf(NegTrm, NegSpc))
	if !granted {
		t.Fatal("trm not granted")
	}
	stream := speculativeConnect(t, client, echoServer(t), authorization, ConnectUDPPathForKey(key))
	if got := status(t, stream); got != http.StatusOK {
		t.Fatalf("CONNECT: %d, want 200", got)
	}
	echoes(t, stream)
	select {
	case <-verified:
		t.Fatal("a stream that found its session took the speculative path")
	default:
	}
}

// decoyStatus is what the relay answers a CONNECT stream that is not TCP-TERM's on a fresh connection.
func decoyStatus(t *testing.T, f *https3Fixture, destination string) int {
	t.Helper()
	client := newH3Client(t, f.mustDial(t))
	return status(t, speculativeConnect(t, client, destination, "Bearer nothing", ""))
}

// TestSpeculativeStreamNeedsTheFlag: without -tcp-termination-speculative (an old relay, or the flag off) a
// speculative stream that arrives before its session is the decoy's, at once, exactly as before.
func TestSpeculativeStreamNeedsTheFlag(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := spcRelay(t, key, false)
	verified := hookVerified(t)
	echo := echoServer(t)
	want := decoyStatus(t, f, echo)
	client := newH3Client(t, f.mustDial(t))
	started := time.Now()
	if got := status(t, speculativeConnect(t, client, echo, bearerOf(t, client, key), ConnectUDPPathForKey(key))); got != want {
		t.Fatalf("speculative CONNECT without the flag: %d, want the decoy's %d", got, want)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("the decoy answered after %v", waited)
	}
	if len(verified) != 0 {
		t.Fatal("the speculative path ran without the flag")
	}
	// spc is not granted either.
	plain := newRelayHub(nil, RelayConfig{Upstream: netip.MustParseAddrPort("127.0.0.1:51820"),
		Negotiation: Negotiation{Offer: NegSetOf(NegTrm)}}, HTTPS3Options{}, true)
	if _, _, granted, _ := plain.negotiate(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegTrm, NegSpc)}.Header()); plain.speculative || granted.bits.Has(NegSpc) {
		t.Fatal("spc granted without the flag")
	}
}

// TestSpeculativeStreamUnverified: with the flag on, nothing changes for someone without the key: an unknown key
// path, or a known path with a bearer that does not verify (another connection's), gets the decoy's answer at once
// and never waits.
func TestSpeculativeStreamUnverified(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := spcRelay(t, key, true)
	verified := hookVerified(t)
	echo := echoServer(t)
	want := decoyStatus(t, f, echo)
	other := newH3Client(t, f.mustDial(t))
	foreign := bearerOf(t, other, key) // valid for another connection only: bound to that TLS session
	for name, c := range map[string]struct{ authorization, path string }{
		"unknown path":       {"", ConnectUDPPathForKey(bytes.Repeat([]byte{9}, KeySize))},
		"wrong bearer":       {"Bearer wrong", ConnectUDPPathForKey(key)},
		"another connection": {foreign, ConnectUDPPathForKey(key)},
		"no bearer":          {"", ConnectUDPPathForKey(key)},
	} {
		client := newH3Client(t, f.mustDial(t))
		authorization := c.authorization
		if name == "unknown path" {
			authorization = bearerOf(t, client, key)
		}
		started := time.Now()
		if got := status(t, speculativeConnect(t, client, echo, authorization, c.path)); got != want {
			t.Errorf("%s: %d, want the decoy's %d", name, got, want)
		}
		if waited := time.Since(started); waited > time.Second {
			t.Errorf("%s: answered after %v", name, waited)
		}
	}
	if len(verified) != 0 {
		t.Fatal("an unverified stream reached the wait")
	}
}

// TestSpeculativeStreamWithoutTrm: a verified speculative stream whose session ends up without trm (the client did
// not ask, or the relay did not grant) is answered 503 as soon as the session's 200 is decided, and one whose
// CONNECT-UDP request never comes after the bounded wait: the client sends such flows through WireGuard.
func TestSpeculativeStreamWithoutTrm(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := spcRelay(t, key, true)
	verified := hookVerified(t)
	echo := echoServer(t)
	client := newH3Client(t, f.mustDial(t))
	stream := speculativeConnect(t, client, echo, bearerOf(t, client, key), ConnectUDPPathForKey(key))
	<-verified
	if _, granted := trmSession(t, client, key, 0); granted {
		t.Fatal("trm granted without being asked")
	}
	started := time.Now()
	if got := status(t, stream); got != http.StatusServiceUnavailable {
		t.Fatalf("speculative CONNECT on a session without trm: %d, want 503", got)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("the 503 came %v after the session's 200", waited)
	}
	// Later streams on that connection do not wait either.
	started = time.Now()
	if got := status(t, speculativeConnect(t, client, echo, bearerOf(t, client, key), ConnectUDPPathForKey(key))); got != http.StatusServiceUnavailable {
		t.Fatalf("later speculative CONNECT: %d, want 503", got)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("a decided connection made a stream wait %v", waited)
	}

	lonely := newH3Client(t, f.mustDial(t))
	started = time.Now()
	if got := status(t, speculativeConnect(t, lonely, echo, bearerOf(t, lonely, key), ConnectUDPPathForKey(key))); got != http.StatusServiceUnavailable {
		t.Fatalf("speculative CONNECT without any session: %d, want 503", got)
	}
	if waited := time.Since(started); waited < tcpTermSpeculativeWait-200*time.Millisecond || waited > tcpTermSpeculativeWait+2*time.Second {
		t.Fatalf("waited %v, want about %v", waited, tcpTermSpeculativeWait)
	}
}

// TestSpcOnlyWithTrm: spc is granted only together with trm, and never offered by a relay that terminates no TCP.
func TestSpcOnlyWithTrm(t *testing.T) {
	both := newRelayHub(nil, RelayConfig{Upstream: netip.MustParseAddrPort("127.0.0.1:51820"),
		Negotiation: Negotiation{Offer: NegSetOf(NegTrm, NegSpc)}}, HTTPS3Options{}, true)
	if !both.speculative {
		t.Fatal("spc not offered with trm")
	}
	_, _, granted, _ := both.negotiate(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegSpc)}.Header())
	if granted.bits.Has(NegSpc) {
		t.Fatal("spc granted to a client that did not ask for trm")
	}
	_, _, granted, _ = both.negotiate(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegTrm, NegSpc)}.Header())
	if !granted.bits.Has(NegSpc) || !granted.bits.Has(NegTrm) {
		t.Fatalf("granted %v, want trm and spc", granted.bits)
	}
	_, _, granted, _ = both.negotiateTCP(ClientFeatures{Negotiates: true, Bits: NegSetOf(NegTrm, NegSpc)}.Header())
	if granted.bits.Has(NegSpc) {
		t.Fatal("spc granted on the TCP carrier")
	}
	remote := newRelayHub(nil, RelayConfig{Upstream: netip.MustParseAddrPort("192.0.2.1:51820"),
		Negotiation: Negotiation{Offer: NegSetOf(NegTrm, NegSpc)}}, HTTPS3Options{}, true)
	if remote.speculative || remote.negotiation.Offer.Has(NegSpc) {
		t.Fatal("spc offered by a relay that terminates no TCP")
	}
}
