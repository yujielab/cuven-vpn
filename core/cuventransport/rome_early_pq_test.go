package cuventransport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Review item 2: a type 2 login in 0-RTT data is checked for X25519MLKEM768 before anything is dialed (ROME-v1 §5.2
// step 1), as a 1-RTT login is. The client's reads are held, so the server handles the early request before the
// handshake completes (the branch the check had skipped). A resumption with X25519 alone gets the website's answer and
// dials nothing; a post-quantum resumption with the same Rome ticket then logs in.
func TestRomeEarlyLoginNeedsPQ(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, EarlyData: true}, u.line(""))
	var accepts atomic.Int64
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
			accepts.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	echo := ln.Addr().String()
	quicConfig := &quic.Config{EnableDatagrams: true}

	// A fresh key login (post-quantum) for a TLS session ticket and a Rome ticket.
	config := f.cert.client(http3.NextProtoH3)
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	config.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	conn1, err := quic.DialAddr(t.Context(), f.udp.String(), config, quicConfig)
	if err != nil {
		t.Fatal(err)
	}
	c1 := &romeQClient{conn: conn1, client: (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn1)}
	<-c1.client.ReceivedSettings()
	_, _, _, ticket, _ := openSessionQ(t, c1, u)
	time.Sleep(100 * time.Millisecond) // the TLS session ticket arrives after the handshake
	_ = conn1.CloseWithError(0, "")

	attempt := func(curve tls.CurveID) int {
		t.Helper()
		config.CurvePreferences = []tls.CurveID{curve}
		holder := &flightRecorder{PacketConn: localSocket(t), held: make(chan struct{})}
		transport := &quic.Transport{Conn: holder}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := transport.DialEarly(ctx, f.udp, config, quicConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		if !conn.ConnectionState().Offered0RTT {
			t.Fatal("the client has no 0-RTT keys (no session ticket allowing early data)")
		}
		a, err := rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], true, nil, "relay.test")
		if err != nil {
			t.Fatal(err)
		}
		client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
		str, err := client.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req := flowRequest(echo, a.String())
		req.Header.Set("User-Agent", "")
		if err := str.SendRequestHeader(req); err != nil {
			t.Fatal(err)
		}
		holder.release() // the request went out in 0-RTT; the handshake completes after it
		rsp, err := str.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		if !conn.ConnectionState().Used0RTT {
			t.Fatal("the server did not accept 0-RTT")
		}
		return rsp.StatusCode
	}
	if status := attempt(tls.X25519); status != http.StatusNotFound {
		t.Fatalf("a 0-RTT ticket login without X25519MLKEM768: %d, want the website's 404", status)
	}
	if n := accepts.Load(); n != 0 {
		t.Fatalf("a 0-RTT ticket login without X25519MLKEM768 dialed the destination (%d accepts)", n)
	}
	if status := attempt(tls.X25519MLKEM768); status != http.StatusOK {
		t.Fatalf("post-quantum 0-RTT login with the same ticket: %d", status)
	}
}
