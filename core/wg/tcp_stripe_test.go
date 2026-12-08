package wg

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// stripeSwitches turns striping on for one test: the relay's member limit and the client's wish.
func stripeSwitches(t *testing.T, relay, client int) {
	t.Helper()
	cuventransport.TCPStripeMembers.Store(int32(relay))
	SetTCPStripes(client)
	SetTCPStripeAdaptive(false)
	t.Cleanup(func() {
		cuventransport.TCPStripeMembers.Store(0)
		SetTCPStripes(0)
		SetTCPStripeAdaptive(false)
	})
}

func stripeNumbered(i int) []byte {
	data := make([]byte, 200)
	copy(data, []byte{4, 0, 0, 0}) // a WireGuard transport message
	binary.BigEndian.PutUint32(data[4:], uint32(i))
	return data
}

func stripeMembers(c *tcpCarrier) int {
	if s := tcpStripeCounters.newest.Load(); s != nil && s.c == c {
		return int(s.count.Load())
	}
	return 0
}

func stripeWaitMembers(t *testing.T, c *tcpCarrier, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for stripeMembers(c) != n {
		if time.Now().After(deadline) {
			t.Fatalf("the session has %d connections, want %d (%+v)", stripeMembers(c), n, ReadTCPStripeStats())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stripeExchange sends n numbered WireGuard messages each way through carrier and the relay and checks that every
// one arrives, in the sender's order.
func stripeExchange(t *testing.T, relay *tcpRelay, carrier *tcpCarrier, codec *cuventransport.Codec, first, n int) {
	t.Helper()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for i := first; i < first+n; i++ {
			envelope, err := codec.Seal(cuventransport.ClientToServer, cuventransport.Data, stripeNumbered(i))
			if err != nil {
				t.Error(err)
				return
			}
			// Paced below what loopback carries, so that neither the queue's CoDel nor the relay's UDP socket drops:
			// the test is about order and completeness of what the carrier accepted.
			for carrier.queue.DataQueued() > 32 {
				time.Sleep(200 * time.Microsecond)
			}
			if err := carrier.writePacket(envelope); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var buf [cuventransport.MaxDatagramSize]byte
	var peer net.Addr
	_ = relay.upstream.SetReadBuffer(4 << 20)
	for i := first; i < first+n; i++ {
		relay.upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
		m, from, err := relay.upstream.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("upstream message %d: %v (%+v)", i, err, ReadTCPStripeStats())
		}
		if !bytes.Equal(buf[:m], stripeNumbered(i)) {
			t.Fatalf("upstream position %d holds message %d", i, binary.BigEndian.Uint32(buf[4:]))
		}
		peer = from
	}
	<-sent
	go func() {
		for i := first; i < first+n; i++ {
			if _, err := relay.upstream.WriteTo(stripeNumbered(i), peer); err != nil {
				t.Error(err)
				return
			}
			if i%16 == 15 {
				time.Sleep(time.Millisecond) // the relay's UDP socket buffer and its queue's CoDel are not the subject
			}
		}
	}()
	for i := first; i < first+n; i++ {
		kind, payload := tcpReceive(t, carrier, codec)
		if kind != cuventransport.Data || !bytes.Equal(payload, stripeNumbered(i)) {
			t.Fatalf("downstream position %d holds kind %v, message %d", i, kind, binary.BigEndian.Uint32(payload[4:]))
		}
	}
}

func TestTCPStripeThroughRelay(t *testing.T) {
	stripeSwitches(t, 4, 6) // the relay grants its limit
	before := ReadTCPStripeStats()
	joinsBefore := cuventransport.StripeRelayCounters.Joins.Load()
	relay := tcpStartRelay(t, cuventransport.HTTPS3Options{})
	carrier, codec := tcpOpen(t, relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}}))
	tcpProbe(t, carrier, codec)
	stripeWaitMembers(t, carrier, 4)
	stripeExchange(t, relay, carrier, codec, 0, 3000)
	stats := ReadTCPStripeStats()
	if stats.Sessions != before.Sessions+1 || stats.Joined != before.Joined+3 || stats.Members != 4 {
		t.Fatalf("stats %+v (before %+v)", stats, before)
	}
	if stats.Skipped != before.Skipped || stats.Late != before.Late {
		t.Fatalf("the resequencer gave up on envelopes on a clean path: %+v", stats)
	}
	if got := cuventransport.StripeRelayCounters.Joins.Load() - joinsBefore; got != 3 {
		t.Fatalf("the relay admitted %d joins, want 3", got)
	}

	// A joined connection that dies is replaced, and the session carries on in order.
	s := tcpStripeCounters.newest.Load()
	s.mu.Lock()
	var victim *stripeLink
	for l := range s.members {
		if !l.first {
			victim = l
			break
		}
	}
	s.mu.Unlock()
	victim.conn.tcp.Close()
	deadline := time.Now().Add(10 * time.Second)
	for ReadTCPStripeStats().Joined < before.Joined+4 || stripeMembers(carrier) != 4 {
		if time.Now().After(deadline) {
			t.Fatalf("the lost connection was not replaced: %+v", ReadTCPStripeStats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	stripeExchange(t, relay, carrier, codec, 3000, 1000)

	// Closing the carrier closes every connection, and the relay forgets the session.
	carrier.Close()
	deadline = time.Now().Add(5 * time.Second)
	for stripeMembers(carrier) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections outlive the carrier", stripeMembers(carrier))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTCPStripeNeedsBothEnds: a relay without -tcp-stripe ignores the request header, and a relay with it serves a
// client that does not ask, both exactly as before: one connection, plain capsules.
func TestTCPStripeNeedsBothEnds(t *testing.T) {
	for name, switches := range map[string][2]int{"relay off": {0, 4}, "client off": {4, 0}} {
		t.Run(name, func(t *testing.T) {
			stripeSwitches(t, switches[0], switches[1])
			before := ReadTCPStripeStats()
			relay := tcpStartRelay(t, cuventransport.HTTPS3Options{})
			carrier, codec := tcpOpen(t, relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}}))
			tcpProbe(t, carrier, codec)
			stripeExchange(t, relay, carrier, codec, 0, 200)
			if stats := ReadTCPStripeStats(); stats.Sessions != before.Sessions || stats.Joined != before.Joined {
				t.Fatalf("a striped session without both switches: %+v", stats)
			}
		})
	}
}

// TestTCPStripeJoinNeedsTheSession: a connection with a valid bearer but no valid token of a live session does not
// join anything, whatever it claims.
func TestTCPStripeJoinNeedsTheSession(t *testing.T) {
	stripeSwitches(t, 4, 2)
	relay := tcpStartRelay(t, cuventransport.HTTPS3Options{})
	o := relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}})
	carrier, codec := tcpOpen(t, o)
	stripeWaitMembers(t, carrier, 2)
	session := tcpStripeCounters.newest.Load()

	join := func(header func(c *tcpCarrier) string) int {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := dialTCPCarrier(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		authorization, err := cuventransport.HTTPS2Authorization(o.relayKey, chrometls.Session(c.tls))
		if err != nil {
			t.Fatal(err)
		}
		client, err := chrometls.NewHTTP2ClientConn(c.tls)
		if err != nil {
			t.Fatal(err)
		}
		body, writer := io.Pipe()
		defer writer.Close()
		response, err := client.RoundTrip((&http.Request{
			Method: http.MethodPost,
			URL:    &url.URL{Scheme: "https", Host: o.authority, Path: cuventransport.StreamPathForKey(o.relayKey)},
			Host:   o.authority,
			Header: http.Header{
				"Authorization":             {authorization},
				http3.CapsuleProtocolHeader: {cuventransport.ConnectUDPCapsuleValue},
				cuventransport.StripeHeader: {header(c)},
			},
			Body: body, ContentLength: -1,
		}).WithContext(ctx))
		if err != nil {
			return 0 // the relay closes a refused connection at once; its 409 may not survive the close
		}
		response.Body.Close()
		return response.StatusCode
	}
	refused := func(status int) bool { return status == 0 || status == http.StatusConflict }
	joinsBefore := cuventransport.StripeRelayCounters.Joins.Load()
	// A token made for another TLS connection (here: the session's own first connection).
	if status := join(func(*tcpCarrier) string {
		h, _ := session.key.JoinHeader(chrometls.Session(carrier.tls))
		return h
	}); !refused(status) {
		t.Fatalf("a token of another connection: HTTP %d", status)
	}
	// A token of a session that does not exist (derived from the joiner itself).
	if status := join(func(c *tcpCarrier) string {
		k, _ := cuventransport.NewStripeKey(o.relayKey, chrometls.Session(c.tls))
		h, _ := k.JoinHeader(chrometls.Session(c.tls))
		return h
	}); !refused(status) {
		t.Fatalf("a token of no session: HTTP %d", status)
	}
	if status := join(func(*tcpCarrier) string { return "j=garbage" }); !refused(status) {
		t.Fatalf("a malformed token: HTTP %d", status)
	}
	// The session is full (limit 2): even a valid token is refused.
	if status := join(func(c *tcpCarrier) string {
		h, _ := session.key.JoinHeader(chrometls.Session(c.tls))
		return h
	}); !refused(status) {
		t.Fatalf("a join beyond the limit: HTTP %d", status)
	}
	if got := cuventransport.StripeRelayCounters.Joins.Load(); got != joinsBefore {
		t.Fatalf("the relay admitted %d joins", got-joinsBefore)
	}
	// The session is unharmed.
	stripeExchange(t, relay, carrier, codec, 0, 200)
}

// TestTCPStripeAdaptiveStaysSingle: with the adaptive rule, a path without loss keeps the one connection.
func TestTCPStripeAdaptiveStaysSingle(t *testing.T) {
	stripeSwitches(t, 4, 4)
	SetTCPStripeAdaptive(true)
	before := ReadTCPStripeStats()
	relay := tcpStartRelay(t, cuventransport.HTTPS3Options{})
	carrier, codec := tcpOpen(t, relay.options(cuventransport.ClientFeatures{SessionID: [cuventransport.SessionIDSize]byte{1}}))
	stripeExchange(t, relay, carrier, codec, 0, 2000)
	time.Sleep(3 * stripeSample)
	stripeExchange(t, relay, carrier, codec, 2000, 2000)
	if stats := ReadTCPStripeStats(); stats.Sessions != before.Sessions+1 || stats.Joined != before.Joined || stripeMembers(carrier) != 1 {
		t.Fatalf("a clean path grew connections: %+v", stats)
	}
}
