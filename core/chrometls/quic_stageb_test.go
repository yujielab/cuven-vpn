package chrometls

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
)

func dialStageB(t *testing.T, addr net.Addr, o QUICOptions) (*quic.Conn, error) {
	t.Helper()
	o.StageB = true
	c, err := QUICPersonaConfig(&quic.Config{HandshakeIdleTimeout: 3 * time.Second}, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return quic.DialAddr(ctx, addr.String(), &tls.Config{ServerName: "127.0.0.1"}, c)
}

// TestStageBQUIC runs the persona's QUIC hello on cuventls against quic-go's
// server: exporter equal, the hybrid group reported, resumption, pin refusal.
func TestStageBQUIC(t *testing.T) {
	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	cache := cuventls.NewLRUClientSessionCache(4)
	conn, err := dialStageB(t, addr, QUICOptions{Pin: pin, StageBCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	exporterMatches(t, conn)
	if g := conn.ConnectionState().TLS.CurveID; g != tls.X25519MLKEM768 {
		t.Fatalf("group %v", g)
	}
	time.Sleep(50 * time.Millisecond)
	conn.CloseWithError(0, "")
	again, err := dialStageB(t, addr, QUICOptions{Pin: pin, StageBCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	if !again.ConnectionState().TLS.DidResume {
		t.Fatal("did not resume")
	}
	exporterMatches(t, again)
	again.CloseWithError(0, "")
	wrong := bytes.Clone(pin)
	wrong[0] ^= 1
	if c, err := dialStageB(t, addr, QUICOptions{Pin: wrong}); err == nil {
		c.CloseWithError(0, "")
		t.Fatal("pin mismatch accepted")
	}
}

// TestStageBQUICClientRandom carries the client_random token on QUIC: the
// server's ClientHello tap (quic-go patch 10) sees a random that is the
// hook's value over that same hello. This is the Mirage-on-QUIC path.
func TestStageBQUICClientRandom(t *testing.T) {
	config, _, pin := newServerTLS(t)
	config = config.Clone()
	config.NextProtos = []string{"h3"}
	var mu sync.Mutex
	var hellos [][]byte
	ln, err := quic.ListenAddr("127.0.0.1:0", config, &quic.Config{ServerHelloTap: func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		mu.Lock()
		hellos = append(hellos, bytes.Clone(hello))
		mu.Unlock()
		return quic.ServerHelloDecision{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	var seen []byte
	conn, err := dialStageB(t, ln.Addr(), QUICOptions{Pin: pin, ClientRandom: func(transcript []byte) ([]byte, error) {
		seen = transcript
		return tokenOf(transcript), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	conn.CloseWithError(0, "")
	mu.Lock()
	defer mu.Unlock()
	if len(hellos) != 1 {
		t.Fatalf("%d hellos tapped", len(hellos))
	}
	raw := hellos[0]
	zeroed := bytes.Clone(raw)
	clear(zeroed[6:38])
	if !bytes.Equal(zeroed, seen) || !bytes.Equal(raw[6:38], tokenOf(zeroed)) {
		t.Fatal("the tapped hello does not carry the hook's random over itself")
	}
	// The uTLS driver refuses a ClientRandom rather than ignore it.
	if _, err := QUICDriver(QUICOptions{Pin: pin, ClientRandom: func([]byte) ([]byte, error) { return make([]byte, 32), nil }})(&tls.Config{}); err == nil {
		t.Fatal("uTLS driver accepted ClientRandom")
	}
}
