package wg

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// trmEcho accepts TCP connections on loopback and echoes them; it returns its address.
func trmEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// trmConnectStatus opens a TCP-TERM CONNECT stream on carrier exactly as tcpTerm.openTCP does (the exporter-bound
// side authorization), and returns the relay's status; on 200 it also checks a round trip to the echo destination.
func trmConnectStatus(t *testing.T, carrier *https3Carrier, relayKey []byte, destination string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	authorization, err := carrier.sideAuthorization(relayKey)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := carrier.client.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.SendRequestHeader((&http.Request{Method: http.MethodConnect, Host: destination,
		URL: &url.URL{Host: destination}, Header: http.Header{"Authorization": {authorization}}}).WithContext(ctx)); err != nil {
		t.Fatal(err)
	}
	response, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode == http.StatusOK {
		if _, err := stream.Write([]byte("ping\n")); err != nil {
			t.Fatal(err)
		}
		if line, err := bufio.NewReader(stream).ReadString('\n'); err != nil || line != "ping\n" {
			t.Fatalf("echo through the CONNECT stream: %q, %v", line, err)
		}
	}
	return response.StatusCode
}

// TCP-TERM on a 快速恢复连接 (0-RTT) session: the relay admitted the session by the early form, and the session's
// CONNECT streams carry the exporter-bound bearer, as on a cold session. The relay must serve them (0.2.1 compared
// them with the early form, answered as the decoy, and the device reset every new TCP connection of the session).
func TestTCPTermOnFastResumedSession(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{
		Negotiation: cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegTrm)},
		EgressAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, cuventransport.HTTPS3Options{EarlyData: true})
	echo := trmEcho(t)
	opts := fastResumeOptions(env, NewSessionCaches())
	opts.client = cuventransport.ClientFeatures{Negotiates: true, Bits: cuventransport.NegSetOf(cuventransport.NegTrm)}
	opts.trm = func() bool { return true }

	cold, early, used := connectProbed(t, opts)
	if early || used {
		t.Fatalf("a cold connection took 0-RTT (early %v, used %v)", early, used)
	}
	if !cold.relayFeatures().Granted(cuventransport.NegTrm) {
		t.Fatal("trm not granted to the cold session")
	}
	if status := trmConnectStatus(t, cold, env.relayKey, echo); status != http.StatusOK {
		t.Fatalf("cold session: CONNECT status %d, want 200", status)
	}
	ticket := awaitTicket(t, opts, nil)
	cold.Close()

	for i := range 2 {
		resumed, early, used := connectProbed(t, opts)
		if !early || !used {
			t.Fatalf("resumption %d: early %v, used 0-RTT %v", i, early, used)
		}
		if !resumed.relayFeatures().Granted(cuventransport.NegTrm) {
			t.Fatalf("resumption %d: trm not granted to the early session", i)
		}
		select {
		case <-resumed.conn.HandshakeComplete(): // tcpTerm.granted opens no stream before
		case <-time.After(10 * time.Second):
			t.Fatal("the early session's handshake never completed")
		}
		for j := range 3 {
			if status := trmConnectStatus(t, resumed, env.relayKey, echo); status != http.StatusOK {
				t.Fatalf("resumption %d, stream %d: CONNECT status %d on a 0-RTT session, want 200", i, j, status)
			}
		}
		ticket = awaitTicket(t, opts, ticket)
		resumed.Close()
	}
}

// The early stream window is built in (builtin.go "early-window"): on by default, and the lab's kill-switch turns
// it off alone.
func TestTCPTermEarlyWindowBuiltIn(t *testing.T) {
	t.Cleanup(func() { applyBuiltins("") })
	applyBuiltins("")
	if !tcpTermEarlyWindow.Load() || !tcpTermSpeculative.Load() {
		t.Fatal("the early stream window or the speculative first flight is off by default")
	}
	applyBuiltins("early-window")
	if tcpTermEarlyWindow.Load() || !tcpTermSpeculative.Load() {
		t.Fatal("CUVEN_LAB_OFF=early-window did not turn the early window alone off")
	}
}

// What the early window buys, through tcpTerm.openTCP's own optimistic branch: with the switch on, a TCP-TERM
// connection takes a response larger than the initial 64 KiB stream window before the device has read the relay's
// 200; with the switch off (the opt-out) the relay is held to the initial window until the 200 has been read and
// answered with the raise, one round trip later.
func TestTCPTermEarlyWindowLetsFirstFlightPast64K(t *testing.T) {
	const response = 400 << 10
	// The destination sends the whole response at once and keeps the connection open.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Write(make([]byte, response)); time.Sleep(10 * time.Second); c.Close() }()
		}
	}()
	env := itestStart(t, cuventransport.RelayConfig{
		Negotiation: cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegTrm)},
		EgressAllow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, cuventransport.HTTPS3Options{})
	opts := fastResumeOptions(env, NewSessionCaches())
	opts.client = cuventransport.ClientFeatures{Negotiates: true, Bits: cuventransport.NegSetOf(cuventransport.NegTrm)}
	opts.trm = func() bool { return true }
	carrier, _, _ := connectProbed(t, opts)
	if !carrier.relayFeatures().Granted(cuventransport.NegTrm) {
		t.Fatal("trm not granted")
	}
	select {
	case <-carrier.conn.HandshakeComplete(): // tcpTerm.granted needs it
	case <-time.After(10 * time.Second):
		t.Fatal("the handshake never completed")
	}
	// A tunnel's TCP-TERM state in 标准 with this carrier installed and no speculation: openTCP takes its
	// ordinary optimistic branch on an authorized carrier.
	cfg := env.cfg
	cfg.TCPTermination, cfg.Mode = true, ModeStandard
	mgr := &carrierManager{}
	mgr.current.Store(&activeCarrier{conn: carrier})
	term := newTCPTerm(cfg, mgr, newMemoryTUN(1280), env.relayKey, 1280)
	optimistic, early := tcpTermOptimistic.Load(), tcpTermEarlyWindow.Load()
	t.Cleanup(func() { SetTCPTermOptimistic(optimistic); SetTCPTermEarlyWindow(early) })
	SetTCPTermOptimistic(true)
	if term.speculating() != nil || term.granted() != carrier {
		t.Fatal("the test's TCP-TERM state does not open on the installed carrier")
	}
	// received opens one connection through openTCP, never reads it, and returns the bytes the carrier's
	// connection took in the next 700 ms.
	received := func(on bool) uint64 {
		SetTCPTermEarlyWindow(on)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		before := carrier.conn.ConnectionStats().BytesReceived
		conn, err := term.openTCP(ctx, ln.Addr().String())
		if err != nil {
			t.Fatalf("openTCP (early window %v): %v", on, err)
		}
		defer conn.Close()
		time.Sleep(700 * time.Millisecond)
		return carrier.conn.ConnectionStats().BytesReceived - before
	}
	held := received(false)
	if held > 200<<10 {
		t.Fatalf("switch off: the connection took %d bytes before the 200 was read, want about the 64 KiB stream window", held)
	}
	if got := received(true); got < response {
		t.Fatalf("switch on: the connection took %d bytes before the 200 was read, want the whole %d (off: %d)", got, response, held)
	}
	if again := received(false); again > 200<<10 {
		t.Fatalf("switch off again: %d bytes before the 200 was read (the opt-out does not hold)", again)
	}
}
