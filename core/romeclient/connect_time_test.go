package romeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Connect time, in process (R18): the product client's Session against a real relay (cuventransport), through a UDP
// forwarder that holds every packet for a fixed one-way delay. It measures Start to the first destination byte of
// a flow opened as soon as Start returns, which is what the engine does (it opens the tunnel when Start returns and
// the device's first SYN becomes OpenTCP), in round trips of the emulated path. The destination is on loopback, so
// the relay's own dial adds nothing.

// delayLink forwards UDP between clients and the relay, holding each packet for delay in each direction, in order.
type delayLink struct {
	front *net.UDPConn
	relay *net.UDPAddr
	delay time.Duration

	mu    sync.Mutex
	backs map[netip.AddrPort]*net.UDPConn
	// up and down count the packets of each direction.
	up, down atomic.Int64
}

type delayed struct {
	at   time.Time
	b    []byte
	send func([]byte)
}

func newDelayLink(t *testing.T, relay *net.UDPAddr, delay time.Duration) *delayLink {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	l := &delayLink{front: front, relay: relay, delay: delay, backs: map[netip.AddrPort]*net.UDPConn{}}
	upQ := make(chan delayed, 4096)
	go l.release(upQ)
	t.Cleanup(func() {
		_ = front.Close()
		l.mu.Lock()
		for _, b := range l.backs {
			_ = b.Close()
		}
		l.mu.Unlock()
	})
	go func() {
		defer close(upQ)
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			back := l.back(from)
			if back == nil {
				return
			}
			l.up.Add(1)
			upQ <- delayed{time.Now().Add(delay), append([]byte(nil), buf[:n]...), func(b []byte) { _, _ = back.Write(b) }}
		}
	}()
	return l
}

func (l *delayLink) release(q <-chan delayed) {
	for d := range q {
		time.Sleep(time.Until(d.at))
		d.send(d.b)
	}
}

// back returns the socket that stands for one client towards the relay.
func (l *delayLink) back(client netip.AddrPort) *net.UDPConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.backs[client]; b != nil {
		return b
	}
	b, err := net.DialUDP("udp4", nil, l.relay)
	if err != nil {
		return nil
	}
	l.backs[client] = b
	downQ := make(chan delayed, 4096)
	go l.release(downQ)
	go func() {
		defer close(downQ)
		buf := make([]byte, 65536)
		for {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			l.down.Add(1)
			downQ <- delayed{time.Now().Add(l.delay), append([]byte(nil), buf[:n]...),
				func(p []byte) { _, _ = l.front.WriteToUDPAddrPort(p, client) }}
		}
	}()
	return b
}

// connectLab is a relay with one Rome user behind a delayLink, and a destination.
type connectLab struct {
	link  rome.Link
	dest  string
	delay time.Duration
	conns atomic.Int64 // connections the destination accepted
}

func startConnectLab(t *testing.T, oneWay time.Duration) *connectLab {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}

	lab := &connectLab{delay: oneWay}
	l := rome.Link{Name: "lab", SNI: "relay.test", Carriers: rome.CarrierQUIC, Hosts: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	sum := sha256.Sum256(der)
	l.Pin = sum[:]
	if _, err := rand.Read(l.KeyID[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(l.Seed[:]); err != nil {
		t.Fatal(err)
	}
	users := filepath.Join(t.TempDir(), "rome-users")
	line := base64.RawURLEncoding.EncodeToString(l.KeyID[:]) + " " +
		base64.RawURLEncoding.EncodeToString(l.PrivateKey().Public().(ed25519.PublicKey)) + " \n"
	if err := os.WriteFile(users, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := cuventransport.NewRomeServer(cuventransport.RomeOptions{UsersFile: users, AllowPrivate: true,
		EarlyData: true, ResumeGrace: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	udp, upstream := listen(), listen()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, serverTLS, serverTLS,
			cuventransport.RelayConfig{Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()},
			cuventransport.HTTPS3Options{Rome: server})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("the relay did not stop")
		}
	})
	path := newDelayLink(t, udp.LocalAddr().(*net.UDPAddr), oneWay)
	l.Port = uint16(path.front.LocalAddr().(*net.UDPAddr).Port)
	lab.link = l

	// The destination answers one byte to the lab's probe ("GET 1\n") and to a complete TLS ClientHello record.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	lab.dest = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			lab.conns.Add(1)
			go func() {
				defer c.Close()
				var got []byte
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					got = append(got, buf[:n]...)
					if strings.HasPrefix(string(got), "GET 1\n") || (rome.ClientHelloLen(got) > 0 && len(got) >= rome.ClientHelloLen(got)) {
						_, _ = c.Write([]byte("1"))
						_, _ = io.Copy(io.Discard, c)
						return
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return lab
}

// connect starts a session and returns how long Start plus a flow's first destination byte took. The session stays
// open long enough for its tickets and the TLS session ticket to arrive, then closes.
func (lab *connectLab) connect(t *testing.T, store TicketStore, allowEarly bool, payload []byte) (time.Duration, Stats) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := New(Config{Link: lab.link, Tickets: store, AllowEarly: allowEarly, Order: []CarrierKind{CarrierQ}})
	defer s.Close()
	start := time.Now()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	conn, err := s.OpenTCP(ctx, lab.dest)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	wrote := make(chan error, 1)
	go func() { _, err := conn.Write(payload); wrote <- err }() // the tunnel's copy of the device's first bytes
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatalf("first byte: %v (session: %v)", err, s.Err())
	}
	elapsed := time.Since(start)
	if err := <-wrote; err != nil {
		t.Fatalf("write: %v", err)
	}
	time.Sleep(4*lab.delay + 100*time.Millisecond)
	return elapsed, s.Stats()
}

// TestConnectTimeRoundTrips shows what each switch saves, in round trips of an emulated 100 ms path: a cold start, a
// start with a ticket but no 0-RTT, and a start in 0-RTT, with the lab's plaintext probe and with a TLS ClientHello
// as the flow's first bytes.
func TestConnectTimeRoundTrips(t *testing.T) {
	if testing.Short() {
		t.Skip("timing over an emulated path")
	}
	const oneWay = 50 * time.Millisecond
	rtt := float64(2 * oneWay)
	lab := startConnectLab(t, oneWay)
	probe, hello := []byte("GET 1\n"), fakeHello()
	type cell struct {
		state   string
		payload string
	}
	measure := func(switches string, c cell) float64 {
		store := NewTicketStore(lab.link)
		payload := probe
		if c.payload == "hello" {
			payload = hello
		}
		if c.state != "cold" {
			withExp(t, "")
			lab.connect(t, store, true, probe) // the earlier session that leaves the tickets
		}
		withExp(t, switches)
		elapsed, stats := lab.connect(t, store, c.state == "0rtt", payload)
		if early := c.state == "0rtt"; stats.Early != early {
			t.Fatalf("[%s] %s: 0-RTT accepted %v, want %v", switches, c.state, stats.Early, early)
		}
		return float64(elapsed) / rtt
	}
	cells := []cell{{"cold", "probe"}, {"ticket", "probe"}, {"0rtt", "probe"}, {"0rtt", "hello"}}
	// Each row adds its switches to builtin=off (the protocol before they were built in); "" is today's defaults.
	rows := []string{"builtin=off", "builtin=off,pipeline", "builtin=off,pipeline,early-flows", "builtin=off,pipeline,early-flows=any",
		"builtin=off,pipeline,early-flows=any,early-gate", ""}
	// Round trips expected (each -0.1/+0.45: scheduling and the handshake's own computation on a loaded machine).
	want := map[string][4]float64{
		"builtin=off":                                     {3, 3, 2, 2},
		"builtin=off,pipeline":                            {2, 2, 2, 2},
		"builtin=off,pipeline,early-flows":                {2, 2, 2, 1},
		"builtin=off,pipeline,early-flows=any":            {2, 2, 1, 1},
		"builtin=off,pipeline,early-flows=any,early-gate": {2, 2, 2, 1},
		"": {2, 2, 2, 1}, // the defaults: pipeline, early-flows (safe subset) and early-gate built in
	}
	got := map[string]map[cell]float64{}
	for _, switches := range rows {
		got[switches] = map[cell]float64{}
		line := fmt.Sprintf("%-50q", switches)
		for i, c := range cells {
			// Load only ever adds time: a cell above its band is measured again, up to twice, and its fastest run
			// kept (CI run 48278842161 under -race: every cell 0.2-0.47 RTT slow, one 2.47 against 2). An extra
			// round trip is 1.0 and still fails; the band is unchanged.
			n := measure(switches, c)
			for retry := 0; retry < 2 && n > want[switches][i]+0.45; retry++ {
				n = min(n, measure(switches, c))
			}
			got[switches][c] = n
			line += fmt.Sprintf("  %s/%s %.2f RTT (%3.0f ms)", c.state, c.payload, n, n*rtt/float64(time.Millisecond))
		}
		t.Log(line)
	}
	for _, switches := range rows {
		for i, c := range cells {
			if n, w := got[switches][c], want[switches][i]; n < w-0.1 || n > w+0.45 {
				t.Errorf("[%s] %s with a %s: %.2f round trips, want %v", switches, c.state, c.payload, n, w)
			}
		}
	}
}
