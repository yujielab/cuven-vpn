package cuventransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/http3"
)

// earlyCCRelay serves an early-data relay that offers bb1, and returns a client session cache holding its ticket.
func earlyCCRelay(t *testing.T, key []byte) (*net.UDPAddr, testCertificate, tls.ClientSessionCache) {
	t.Helper()
	cert := newTestCertificate(t)
	upstream, listener := localSocket(t), localSocket(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeHTTPS3Relay(ctx, listener, cert.server, RelayConfig{Key: key, Upstream: socketAddr(upstream),
			Negotiation: Negotiation{Offer: NegSetOf(NegBB1)}}, HTTPS3Options{EarlyData: true})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
	})
	addr := listener.LocalAddr().(*net.UDPAddr)
	cache := tls.NewLRUClientSessionCache(4)
	socket := localSocket(t)
	transport := &quic.Transport{Conn: socket}
	t.Cleanup(func() { transport.Close() })
	dctx, dcancel := context.WithTimeout(t.Context(), 3*time.Second)
	conn, err := transport.Dial(dctx, addr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
	dcancel()
	if err != nil {
		t.Fatal(err)
	}
	stream, codec := authorize(t, newH3Client(t, conn), key)
	exchangeProbe(t, stream, codec)
	awaitClientTicket(t, cache, nil)
	conn.CloseWithError(0, "")
	return addr, cert, cache
}

// earlyCCRequest sends an early CONNECT-UDP asking for bb1 and returns the relay's answer.
func earlyCCRequest(t *testing.T, h3 *http3.ClientConn, key []byte) *http.Response {
	t.Helper()
	rsp := earlyCCRequestNoFatal(h3, key)
	if rsp == nil {
		t.Fatal("the early request failed")
	}
	return rsp
}

// recordDownlinkSwitch records DownlinkSwitch's calls for the test.
func recordDownlinkSwitch(t *testing.T) <-chan NegBit {
	calls := make(chan NegBit, 4)
	t.Cleanup(func() { DownlinkSwitch = nil }) // after the relay stopped (Cleanup is last-in, first-out)
	DownlinkSwitch = func(_ *quic.Conn, controller NegBit) error {
		calls <- controller
		return nil
	}
	return calls
}

// REL-1b: an early (0-RTT) session granted a downlink controller gets it once its handshake is confirmed, instead of
// the relay-wide -quic-cc for its whole life. Relay-X goes out with the 200, before the controller can run, so it
// does not name it.
func TestEarlySessionGetsDownlinkCCOnConfirm(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	calls := recordDownlinkSwitch(t)
	addr, cert, cache := earlyCCRelay(t, key)
	conn, h3 := dialEarly(t, localSocket(t), addr, earlyClientTLS(cert, cache))
	rsp := earlyCCRequest(t, h3, key)
	if rsp.StatusCode != http.StatusOK || !conn.ConnectionState().Used0RTT {
		t.Fatalf("early request: HTTP %d, 0-RTT %v", rsp.StatusCode, conn.ConnectionState().Used0RTT)
	}
	if ParseRelayExtras(rsp.Header.Get(RelayXHeader)).Granted.Has(NegBB1) {
		t.Fatal("Relay-X names bb1 on the 200 of an early session, before the controller can run")
	}
	select {
	case c := <-calls:
		if c != NegBB1 {
			t.Fatalf("switched to %v, want bb1", c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the early session never got its granted downlink controller (stays on -quic-cc)")
	}
}

// REL-1b: an early session whose handshake is never confirmed keeps the relay-wide controller (patch 19 would refuse
// the switch anyway); nothing is attempted.
func TestEarlySessionUnconfirmedKeepsCC(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	calls := recordDownlinkSwitch(t)
	addr, cert, cache := earlyCCRelay(t, key)
	holder := &finishHolder{PacketConn: localSocket(t)} // the client's Finished never reaches the relay
	_, h3 := dialEarly(t, holder, addr, earlyClientTLS(cert, cache))
	got := make(chan int, 1)
	go func() {
		if rsp := earlyCCRequestNoFatal(h3, key); rsp != nil {
			got <- rsp.StatusCode
		}
	}()
	select {
	case status := <-got:
		if status != http.StatusOK {
			t.Fatalf("early request: HTTP %d", status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer to the early request")
	}
	select {
	case c := <-calls:
		t.Fatalf("switched to %v before the handshake was confirmed", c)
	case <-time.After(500 * time.Millisecond):
	}
}

// earlyCCRequestNoFatal is earlyCCRequest for a goroutine: nil on any error.
func earlyCCRequestNoFatal(h3 *http3.ClientConn, key []byte) *http.Response {
	stream, err := h3.OpenRequestStream(context.Background())
	if err != nil {
		return nil
	}
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	sid := [SessionIDSize]byte(bytes.Repeat([]byte{6}, SessionIDSize))
	client := ClientFeatures{SessionID: sid, Bits: NegSetOf(NegBB1)}.Header()
	authorization, err := HTTPS3EarlyAuthorization(key, nonce, client) // the early tag binds Cuven-Client
	if err != nil {
		return nil
	}
	if err := stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: ConnectUDPProtocol,
		Header: http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization},
			ClientHeader: {client}},
		URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)},
	}); err != nil {
		return nil
	}
	rsp, err := stream.ReadResponse()
	if err != nil {
		return nil
	}
	return rsp
}

// REL-1b: an early session whose granted controller cannot be switched once confirmed gets what a session without the
// grant gets (the guard here); one that ends before confirmation gets nothing.
func TestApplyDownlinkWhenConfirmedFallsBack(t *testing.T) {
	oldTrm, oldGuard := trmSwitch, GuardDefault
	t.Cleanup(func() { trmSwitch, GuardDefault, DownlinkSwitch = oldTrm, oldGuard, nil })
	var guard atomic.Int32
	trmSwitch = func(*quic.Conn, congestion.Controller) error { guard.Add(1); return nil }
	GuardDefault = func() congestion.Controller { return nil }
	DownlinkSwitch = func(*quic.Conn, NegBit) error { return errors.New("refused") }
	h := &relayHub{counters: &RelayCounters{}}
	confirmed := make(chan struct{})
	done := h.applyDownlinkWhenConfirmed(t.Context(), &quic.Conn{}, grant{}, NegSetOf(NegBB1), confirmed)
	close(confirmed)
	<-done
	if guard.Load() != 1 || h.counters.CarrierDownlinkWithdrawn.Load() != 1 {
		t.Fatalf("after a refused switch: guard installed %d times, withdrawn %d; want 1 and 1", guard.Load(),
			h.counters.CarrierDownlinkWithdrawn.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	done = h.applyDownlinkWhenConfirmed(ctx, &quic.Conn{}, grant{}, NegSetOf(NegBB1), make(chan struct{}))
	cancel()
	<-done
	if guard.Load() != 1 {
		t.Fatal("a session that ended before confirmation was switched")
	}
}
