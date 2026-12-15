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

// What the early window buys: a TCP-TERM stream whose window is raised with its CONNECT request (as the optimistic
// open does with the switch on) takes a response larger than the initial 64 KiB stream window before the device
// has read the relay's 200; without the raise the relay is held to the initial window until the 200 has been read
// and answered with the raise, one round trip later.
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
	// received opens a stream as openTCP's optimistic branch does, never reads it, and returns the stream bytes
	// the connection took in the next 700 ms.
	received := func(early bool) uint64 {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		authorization, err := carrier.sideAuthorization(env.relayKey)
		if err != nil {
			t.Fatal(err)
		}
		before := carrier.conn.ConnectionStats().BytesReceived
		stream, err := carrier.client.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		destination := ln.Addr().String()
		if err := stream.SendRequestHeader((&http.Request{Method: http.MethodConnect, Host: destination,
			URL: &url.URL{Host: destination}, Header: http.Header{"Authorization": {authorization}}}).WithContext(ctx)); err != nil {
			t.Fatal(err)
		}
		if early {
			stream.RaiseReceiveWindow(quicStreamWindow, quicConnectionWindow)
		}
		time.Sleep(700 * time.Millisecond)
		got := carrier.conn.ConnectionStats().BytesReceived - before
		stream.CancelRead(0)
		stream.CancelWrite(0)
		return got
	}
	held := received(false)
	if held > 200<<10 {
		t.Fatalf("without the early window the connection took %d bytes before the 200 was read, want about the 64 KiB stream window", held)
	}
	if got := received(true); got < response {
		t.Fatalf("with the early window the connection took %d bytes before the 200 was read, want the whole %d (without: %d)", got, response, held)
	}
}
