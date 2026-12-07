package cuventransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/mirage"
)

// tokenHello returns a Chrome ClientHello handshake message, with a Mirage token of key in its client_random when key
// is set.
func tokenHello(t *testing.T, key []byte) []byte {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	conn := utls.UClient(a, &utls.Config{ServerName: "relay.test", NextProtos: []string{http3.NextProtoH3}}, utls.HelloChrome_Auto)
	if err := conn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if key != nil {
		k, err := mirage.NewKey(key)
		if err != nil {
			t.Fatal(err)
		}
		_, digest, err := mirage.Digest(conn.HandshakeState.Hello.Raw)
		if err != nil {
			t.Fatal(err)
		}
		random, err := k.Random(digest, time.Now(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetClientRandom(random[:]); err != nil {
			t.Fatal(err)
		}
		if err := conn.MarshalClientHello(); err != nil {
			t.Fatal(err)
		}
	}
	return bytes.Clone(conn.HandshakeState.Hello.Raw)
}

// DESIGN19's QUIC DATAGRAM tell: with DatagramMark the QUIC listener's tap offers DATAGRAM only to a hello with a valid,
// first-seen Mirage token; a replay of that hello, a hello without a token and one with another key's get none.
func TestDatagramMarkTap(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ring, err := NewKeyRing([][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	opts := HTTPS3Options{datagramMark: newMirageRouter(MirageStrict, ring, newTokenCache())}
	tap := https3QUICConfig(RelayConfig{}, opts).ServerHelloTap
	if tap == nil {
		t.Fatal("no ServerHelloTap with DatagramMark")
	}
	offered := func(hello []byte) bool {
		d, err := tap(nil, hello)
		if err != nil {
			t.Fatal(err)
		}
		return !d.NoDatagrams
	}
	marked := tokenHello(t, key)
	if !offered(marked) {
		t.Fatal("a hello with a valid token got no DATAGRAM")
	}
	if offered(marked) {
		t.Fatal("a replayed hello got DATAGRAM")
	}
	if offered(tokenHello(t, nil)) {
		t.Fatal("a hello without a token got DATAGRAM")
	}
	if offered(tokenHello(t, bytes.Repeat([]byte{9}, KeySize))) {
		t.Fatal("a hello with another key's token got DATAGRAM")
	}
	if https3QUICConfig(RelayConfig{}, HTTPS3Options{}).ServerHelloTap != nil {
		t.Fatal("a tap without DatagramMark")
	}
}

// End to end: a client without the mark completes the handshake and sees no DATAGRAM support, as with a plain HTTP/3
// server.
func TestDatagramMarkPlainClient(t *testing.T) {
	f := startHTTPS3Relay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)}, HTTPS3Options{DatagramMark: true})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, f.addr.String(), f.cert.client(http3.NextProtoH3), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	if conn.ConnectionState().SupportsDatagrams.Remote {
		t.Fatal("the relay offered DATAGRAM to a client without the mark")
	}
}
