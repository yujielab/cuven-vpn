package cuventransport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
)

// flightRecorder relays a client's datagrams to the server and keeps the first ones it sends. It holds the server's
// first answer until the client has sent two datagrams (or a second has passed), as a real path's round trip does:
// on loopback under load the server's acknowledgement of the first Initial could otherwise reach the client before it
// sends the second, which then carries the server's connection ID and is no longer the first flight an observer sees.
type flightRecorder struct {
	mu     sync.Mutex
	flight [][]byte
}

// recordedDatagrams bounds what a flightRecorder keeps: a first flight is a few datagrams.
const recordedDatagrams = 16

func recordFirstFlight(t *testing.T, server string) (addr string, r *flightRecorder) {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	r = &flightRecorder{}
	var client net.Addr
	var once, twice sync.Once
	ready, two := make(chan struct{}), make(chan struct{})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			once.Do(func() { client = from; close(ready) })
			r.mu.Lock()
			if len(r.flight) < recordedDatagrams {
				r.flight = append(r.flight, bytes.Clone(buf[:n]))
			}
			if len(r.flight) >= 2 {
				twice.Do(func() { close(two) })
			}
			r.mu.Unlock()
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			<-ready
			select {
			case <-two:
			case <-time.After(time.Second):
			}
			_, _ = front.WriteTo(buf[:n], client)
		}
	}()
	return front.LocalAddr().String(), r
}

// TestRomeChromeFirstFlight (ROME-v1 §4.4): a client whose first flight is Chromium 158's, as captured
// (core/chrometls/persona/testdata: hello, transport parameters, the ClientHello cut into CRYPTO pieces in random
// order over two Initial packets with PINGs and PADDING, a 1-byte first packet number) and sent as the Rome client
// sends it (a socket of its own and an empty client SCID, Chromium's), logs in and carries a flow. The server
// reassembles the ClientHello from both datagrams: the first one alone does not complete it. chrometls's tests check
// the layout itself, core/internal/quicpatch the packet number.
func TestRomeChromeFirstFlight(t *testing.T) {
	relay := cuventransport.StartRomeTestRelay(t)
	data, err := os.ReadFile("../chrometls/persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if p.Initial.Chaos == nil {
		t.Fatal("the Chromium 158 persona has no chaos layout")
	}
	p.Initial.SCIDLength = 0
	config, err := chrometls.QUICPersonaConfig(&quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second},
		chrometls.QUICOptions{Persona: p, RootCAs: relay.RootCAs(), OwnSocket: true})
	if err != nil {
		t.Fatal(err)
	}
	addr, rec := recordFirstFlight(t, relay.UDPAddr())
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	udp, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := quic.Dial(ctx, sock, udp, &tls.Config{ServerName: cuventransport.ServerName, NextProtos: []string{http3.NextProtoH3}}, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	if g := conn.ConnectionState().TLS.CurveID; g != tls.X25519MLKEM768 {
		t.Fatalf("group %v, want X25519MLKEM768", g)
	}
	relay.SessionAndEcho(t, conn)

	rec.mu.Lock()
	recorded := rec.flight
	rec.mu.Unlock()
	// The first flight: the client's datagrams up to the one that completes the ClientHello.
	o := quicinitial.NewOpener()
	var a quicinitial.Assembly
	a.Reset()
	var flight [][]byte
	var results []quicinitial.Result
	for _, d := range recorded {
		res := o.Open(d, &a)
		flight, results = append(flight, d), append(results, res)
		if res != quicinitial.More {
			break
		}
	}
	t.Logf("first flight: %d datagrams of %v bytes, assembly %v", len(flight), sizes(flight), results)
	if len(flight) < 2 || results[0] != quicinitial.More || results[len(results)-1] != quicinitial.Done {
		t.Fatalf("not a two-packet first flight: %d datagrams, %v", len(flight), results)
	}
	if h, ok := quicinitial.ParseLongHeader(flight[0]); !ok || len(h.SCID) != 0 {
		t.Fatalf("first Initial's SCID %x, want empty", h.SCID)
	}
	if !bytes.Contains(a.Hello(), []byte(cuventransport.ServerName)) {
		t.Fatal("the reassembled ClientHello has no server name")
	}
}

func sizes(ds [][]byte) []int {
	out := make([]int, len(ds))
	for i, d := range ds {
		out[i] = len(d)
	}
	return out
}
