package quicpatch

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestNoDatagramsPerConnection checks patch 32: a connection whose ClientHello tap chose NoDatagrams reports no local
// DATAGRAM support (ConnectionState and the non-blocking DatagramsEnabledLocally), and http3's server sends that
// connection SETTINGS_H3_DATAGRAM = 0, while another connection on the same listener keeps both (edge's per-connection
// DATAGRAM mark, DESIGN19).
func TestNoDatagramsPerConnection(t *testing.T) {
	tap := func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		return quic.ServerHelloDecision{NoDatagrams: bytes.Contains(hello, []byte("plain.test"))}, nil
	}
	stls := serverTLS(t)
	stls.NextProtos = []string{http3.NextProtoH3}
	ln, err := quic.ListenAddr("127.0.0.1:0", stls, &quic.Config{EnableDatagrams: true, ServerHelloTap: tap})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	server := &http3.Server{EnableDatagrams: true, Handler: http.NotFoundHandler()}
	local := make(chan bool, 4)
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			local <- c.DatagramsEnabledLocally()
			go func() { _ = server.ServeQUICConn(c) }()
		}
	}()
	for _, c := range []struct {
		name string
		want bool
	}{{"marked.test", true}, {"plain.test", false}} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conf := clientTLS()
		conf.ServerName = c.name
		conf.NextProtos = []string{http3.NextProtoH3}
		conn, err := quic.DialAddr(ctx, ln.Addr().String(), conf, &quic.Config{EnableDatagrams: true})
		if err != nil {
			cancel()
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := <-local; got != c.want {
			t.Errorf("%s: DatagramsEnabledLocally %v, want %v", c.name, got, c.want)
		}
		if got := conn.ConnectionState().SupportsDatagrams.Remote; got != c.want {
			t.Errorf("%s: transport parameter offered %v, want %v", c.name, got, c.want)
		}
		cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
		select {
		case <-cc.ReceivedSettings():
		case <-ctx.Done():
			t.Fatalf("%s: no SETTINGS", c.name)
		}
		if got := cc.Settings().EnableDatagrams; got != c.want {
			t.Errorf("%s: SETTINGS_H3_DATAGRAM %v, want %v", c.name, got, c.want)
		}
		conn.CloseWithError(0, "")
		cancel()
	}
}
