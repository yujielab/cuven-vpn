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

// flightRecorder relays a client's datagrams to the server and keeps those it sent before the server's first answer.
type flightRecorder struct {
	mu     sync.Mutex
	flight [][]byte
	done   bool
}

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
	var once sync.Once
	ready := make(chan struct{})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			once.Do(func() { client = from; close(ready) })
			r.mu.Lock()
			if !r.done {
				r.flight = append(r.flight, bytes.Clone(buf[:n]))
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
			r.mu.Lock()
			r.done = true
			r.mu.Unlock()
			<-ready
			_, _ = front.WriteTo(buf[:n], client)
		}
	}()
	return front.LocalAddr().String(), r
}

// TestRomeChromeFirstFlight (ROME-v1 §4.4): a client whose first flight is Chromium 158's, as captured
// (core/chrometls/persona/testdata: hello, transport parameters, and the ClientHello cut into CRYPTO pieces in random
// order over two Initial packets with PINGs and PADDING), logs in and carries a flow. The server reassembles the
// ClientHello from both datagrams: the first one alone does not complete it. chrometls's tests check the layout
// itself.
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
	config, err := chrometls.QUICPersonaConfig(&quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second},
		chrometls.QUICOptions{Persona: p, RootCAs: relay.RootCAs()})
	if err != nil {
		t.Fatal(err)
	}
	addr, rec := recordFirstFlight(t, relay.UDPAddr())
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: sock, ConnectionIDLength: p.Initial.SCIDLength}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	udp, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tr.Dial(ctx, udp, &tls.Config{ServerName: cuventransport.ServerName, NextProtos: []string{http3.NextProtoH3}}, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	if g := conn.ConnectionState().TLS.CurveID; g != tls.X25519MLKEM768 {
		t.Fatalf("group %v, want X25519MLKEM768", g)
	}
	relay.SessionAndEcho(t, conn)

	rec.mu.Lock()
	flight := rec.flight
	rec.mu.Unlock()
	o := quicinitial.NewOpener()
	var a quicinitial.Assembly
	a.Reset()
	results := make([]quicinitial.Result, len(flight))
	for i, d := range flight {
		results[i] = o.Open(d, &a)
	}
	t.Logf("first flight: %d datagrams of %v bytes, assembly %v", len(flight), sizes(flight), results)
	if len(flight) < 2 || results[0] != quicinitial.More || results[len(results)-1] != quicinitial.Done {
		t.Fatalf("not a two-packet first flight: %d datagrams, %v", len(flight), results)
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
