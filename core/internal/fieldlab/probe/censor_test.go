//go:build fieldlab && advlab

package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var (
	clientEnd = netip.MustParseAddrPort("10.201.0.1:40000")
	serverEnd = netip.MustParseAddrPort("10.201.0.2:443")
)

// ipv4 builds an IPv4 packet from src to dst carrying a TCP segment (flags, seq) or a UDP datagram with payload.
// Checksums are left zero: the censor does not read them.
func ipv4(proto uint8, src, dst netip.AddrPort, flags uint8, seq uint32, payload []byte) []byte {
	var transport []byte
	if proto == protoTCP {
		transport = make([]byte, 20)
		binary.BigEndian.PutUint32(transport[4:], seq)
		transport[12] = 5 << 4
		transport[13] = flags
	} else {
		transport = make([]byte, 8)
		binary.BigEndian.PutUint16(transport[4:], uint16(8+len(payload)))
	}
	binary.BigEndian.PutUint16(transport[0:], src.Port())
	binary.BigEndian.PutUint16(transport[2:], dst.Port())
	transport = append(transport, payload...)
	pkt := make([]byte, 20, 20+len(transport))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(20+len(transport)))
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], src.Addr().AsSlice())
	copy(pkt[16:20], dst.Addr().AsSlice())
	return append(pkt, transport...)
}

// tcpFlow sends a SYN and then payload (in one segment) from the client, returning the verdict on the payload.
func tcpFlow(c *Censor, client netip.AddrPort, payload []byte, now time.Time) Verdict {
	c.Packet(ipv4(protoTCP, client, serverEnd, tcpSYN, 1000, nil), true, now)
	return c.Packet(ipv4(protoTCP, client, serverEnd, tcpACK, 1001, payload), true, now)
}

// clientHello returns a crypto/tls ClientHello record for sni.
func clientHello(t testing.TB, sni string) []byte {
	t.Helper()
	client, server := net.Pipe()
	go tls.Client(client, &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2"}}).Handshake()
	buf := make([]byte, 4096)
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	client.Close()
	return buf[:n]
}

// quicInitial returns the first datagram of a quic-go client Initial for sni.
func quicInitial(t testing.TB, sni string) []byte {
	t.Helper()
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go quic.DialAddr(ctx, sink.LocalAddr().String(), &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h3"},
		CurvePreferences: []tls.CurveID{tls.X25519}}, nil)
	buf := make([]byte, 2048)
	sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := sink.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func randomBytes(n int, seed uint64) []byte {
	r := mrand.New(mrand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestClassify(t *testing.T) {
	hello := clientHello(t, "allowed.test")
	f := classifyTCP(hello)
	if f.Kind != TLS || f.SNI != "allowed.test" || len(f.ALPN) != 1 || f.ALPN[0] != "h2" || f.FullyEncrypted {
		t.Fatalf("TLS: %+v", f)
	}
	if f := classifyTCP(hello[:len(hello)/2]); f.Kind != Undecided {
		t.Fatalf("half a ClientHello: %v", f.Kind)
	}
	if f := classifyTCP([]byte("GET / HTTP/1.1\r\n\r\n")); f.Kind != HTTP {
		t.Fatalf("HTTP: %v", f.Kind)
	}
	if f := classifyTCP([]byte("GE")); f.Kind != Undecided {
		t.Fatalf("a method prefix: %v", f.Kind)
	}
	if f := classifyTCP(randomBytes(200, 1)); f.Kind != OtherTCP {
		t.Fatalf("random: %v", f.Kind)
	}
	initial := quicInitial(t, "quic.test")
	if f := classifyUDP(initial); f.Kind != QUIC || f.SNI != "quic.test" {
		t.Fatalf("QUIC: %+v", f)
	}
	corrupted := bytes.Clone(initial)
	corrupted[len(corrupted)-5] ^= 1
	if f := classifyUDP(corrupted); f.Kind != OtherUDP {
		t.Fatalf("a corrupted Initial: %v", f.Kind)
	}
}

func TestCensorRules(t *testing.T) {
	now := time.Unix(1000, 0)
	other := netip.MustParseAddrPort("10.201.0.1:40001")
	t.Run("whitelist", func(t *testing.T) {
		c := NewCensor(Whitelister().Rules)
		defer c.Close()
		if v := tcpFlow(c, clientEnd, randomBytes(100, 3), now); v != Drop {
			t.Fatalf("other TCP: %v", v)
		}
		if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1101, []byte("more")), true, now); v != Drop {
			t.Fatalf("the flow's next packet: %v", v)
		}
		if v := tcpFlow(c, other, clientHello(t, "x.test"), now); v != Pass {
			t.Fatalf("TLS: %v", v)
		}
	})
	t.Run("sni allow list", func(t *testing.T) {
		c := NewCensor(AllowList([]string{"allowed.test", ".corp.test"}, nil).Rules)
		defer c.Close()
		for i, tc := range []struct {
			sni  string
			want Verdict
		}{{"allowed.test", Pass}, {"www.corp.test", Pass}, {"other.test", Drop}, {"corp.test", Drop}} {
			client := netip.AddrPortFrom(clientEnd.Addr(), uint16(41000+i))
			if v := tcpFlow(c, client, clientHello(t, tc.sni), now); v != tc.want {
				t.Errorf("%s: %v, want %v", tc.sni, v, tc.want)
			}
		}
	})
	t.Run("name to address", func(t *testing.T) {
		resolve := map[string][]netip.Addr{"allowed.test": {netip.MustParseAddr("192.0.2.1")}}
		c := NewCensor(AllowList([]string{"allowed.test"}, resolve).Rules)
		defer c.Close()
		if v := tcpFlow(c, clientEnd, clientHello(t, "allowed.test"), now); v != Drop {
			t.Fatalf("an allowed name at another address: %v", v)
		}
	})
	t.Run("quic initial", func(t *testing.T) {
		c := NewCensor(QUICInitialBlock([]string{"blocked.test"}).Rules)
		defer c.Close()
		up := func(client netip.AddrPort, sni string) Verdict {
			return c.Packet(ipv4(protoUDP, client, serverEnd, 0, 0, quicInitial(t, sni)), true, now)
		}
		if v := up(clientEnd, "blocked.test"); v != Drop {
			t.Fatalf("a listed name: %v", v)
		}
		if v := up(other, "fine.test"); v != Pass {
			t.Fatalf("another name: %v", v)
		}
	})
	t.Run("fully encrypted, residual", func(t *testing.T) {
		rules := Rules{FET: true, Action: Reset}
		c := NewCensor(rules)
		defer c.Close()
		if v := tcpFlow(c, clientEnd, randomBytes(200, 4), now); v != Reset {
			t.Fatalf("a fully encrypted flow: %v", v)
		}
		// The residual block covers a new connection from the same address to the same endpoint, even with TLS.
		again := netip.AddrPortFrom(clientEnd.Addr(), 40100)
		if v := c.Packet(ipv4(protoTCP, again, serverEnd, tcpSYN, 1, nil), true, now.Add(time.Minute)); v != Reset {
			t.Fatalf("within the residual block: %v", v)
		}
		if v := tcpFlow(c, again, clientHello(t, "x.test"), now.Add(181*time.Second)); v != Pass {
			t.Fatalf("after the residual block: %v", v)
		}
		if v := c.Packet(ipv4(protoTCP, again, serverEnd, tcpRST, 1, nil), true, now); v != Drop {
			t.Fatalf("a RST is never answered with a RST: %v", v)
		}
	})
	t.Run("byte budget", func(t *testing.T) {
		c := NewCensor(ByteBudget(15000).Rules)
		defer c.Close()
		if v := tcpFlow(c, clientEnd, clientHello(t, "x.test"), now); v != Pass {
			t.Fatal(v)
		}
		down := func(n int) Verdict {
			return c.Packet(ipv4(protoTCP, serverEnd, clientEnd, tcpACK, 0, make([]byte, n)), false, now)
		}
		for range 10 {
			if v := down(1400); v != Pass {
				t.Fatalf("within the budget: %v", v)
			}
		}
		if v := down(1400); v != Drop {
			t.Fatalf("past the budget: %v", v)
		}
		if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 2000, nil), true, now); v != Drop {
			t.Fatalf("the client's packets after the block: %v", v)
		}
	})
	t.Run("in-order bytes only", func(t *testing.T) {
		c := NewCensor(Whitelister().Rules)
		defer c.Close()
		c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpSYN, 1000, nil), true, now)
		// A segment out of order (a gap at the start) is not read.
		if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1500, randomBytes(100, 5)), true, now); v != Pass {
			t.Fatalf("an out-of-order segment: %v", v)
		}
	})
}

// testServerCert is a self-signed certificate for any name.
func testServerCert(t testing.TB) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"site.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveTCP runs handle for every connection on a loopback listener.
func serveTCP(t testing.TB, handle func(net.Conn)) netip.AddrPort {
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
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// TestConformanceProber: an ordinary TLS, HTTP or HTTP/3 server passes; servers that give themselves away do not.
func TestConformanceProber(t *testing.T) {
	cert := testServerCert(t)
	p := &ConformanceProber{Wait: 500 * time.Millisecond, Seed: 1}
	var exempted []netip.AddrPort
	exempt := func(a netip.AddrPort) { exempted = append(exempted, a) }
	ctx := context.Background()

	site := httptestTLS(t, cert)
	if block, why := p.Probe(ctx, site, classifyTCP(clientHello(t, "site.test")), exempt); block {
		t.Fatalf("an ordinary TLS site was blocked: %s", why)
	}
	if len(exempted) == 0 {
		t.Fatal("the prober exempted none of its connections")
	}
	// A TLS-looking proxy that stays silent unless it recognises its client.
	silent := serveTCP(t, func(c net.Conn) { c.SetDeadline(time.Now().Add(time.Second)); io.Copy(io.Discard, c) })
	if block, _ := p.Probe(ctx, silent, classifyTCP(clientHello(t, "site.test")), exempt); !block {
		t.Fatal("a silent TLS endpoint was not blocked")
	}
	plain := serveTCP(t, func(c net.Conn) {
		c.SetDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1024)
		c.Read(buf)
		io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
	})
	if block, why := p.Probe(ctx, plain, classifyTCP([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")), exempt); block {
		t.Fatalf("an HTTP server was blocked: %s", why)
	}
	// A Shadowsocks-like server: it answers its own clients' first flight (a replay included) and resets anything
	// else.
	secret := randomBytes(64, 7)
	shadow := serveTCP(t, func(c net.Conn) {
		c.SetDeadline(time.Now().Add(time.Second))
		buf := make([]byte, len(secret))
		if _, err := io.ReadFull(c, buf); err != nil || !bytes.Equal(buf, secret) {
			c.(*net.TCPConn).SetLinger(0)
			return
		}
		c.Write(randomBytes(32, 8))
	})
	first := classifyTCP(secret)
	if first.Kind != OtherTCP {
		t.Fatalf("the secret classified as %v", first.Kind)
	}
	if block, _ := p.Probe(ctx, shadow, first, exempt); !block {
		t.Fatal("a server that answers replays and resets random bytes was not blocked")
	}
	// A server that reacts to everything alike (silence until the client goes) is not told apart this way.
	alike := serveTCP(t, func(c net.Conn) { c.SetDeadline(time.Now().Add(2 * time.Second)); io.Copy(io.Discard, c) })
	if block, why := p.Probe(ctx, alike, first, exempt); block {
		t.Fatalf("a server that reacts alike was blocked: %s", why)
	}
}

func TestConformanceProberQUIC(t *testing.T) {
	cert := testServerCert(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{Handler: http.NotFoundHandler(), TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	go server.Serve(pc)
	t.Cleanup(func() { server.Close(); pc.Close() })
	p := &ConformanceProber{Wait: 500 * time.Millisecond}
	addr := netip.MustParseAddrPort(pc.LocalAddr().String())
	first := classifyUDP(quicInitial(t, "site.test"))
	if block, why := p.Probe(context.Background(), addr, first, nil); block {
		t.Fatalf("an HTTP/3 server was blocked: %s", why)
	}
	quiet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	if block, _ := p.Probe(context.Background(), netip.MustParseAddrPort(quiet.LocalAddr().String()), first, nil); !block {
		t.Fatal("a silent UDP endpoint was not blocked")
	}
}

// TestProbeThenBlock: the censor probes the endpoint of a new flow, blocks it for every client when the prober says
// so, and passes the prober's own connections.
func TestProbeThenBlock(t *testing.T) {
	now := time.Unix(2000, 0)
	verdicts := make(chan bool, 2) // the first probe blocks; the reprobe after BlockFor does not
	prober := proberFunc(func(ctx context.Context, server netip.AddrPort, first FirstFlight, exempt func(netip.AddrPort)) (bool, string) {
		exempt(netip.MustParseAddrPort("10.201.0.9:5555"))
		return <-verdicts, "test"
	})
	c := NewCensor(Rules{Prober: prober, Now: func() time.Time { return now }, BlockFor: time.Hour})
	defer c.Close()
	verdicts <- true
	verdicts <- false
	if v := tcpFlow(c, clientEnd, clientHello(t, "x.test"), now); v != Pass {
		t.Fatalf("the first flow: %v", v)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !c.Blocked(serverEnd, now) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !c.Blocked(serverEnd, now) {
		t.Fatal("the endpoint was not blocked")
	}
	otherClient := netip.MustParseAddrPort("10.201.0.3:40000")
	if v := tcpFlow(c, otherClient, clientHello(t, "x.test"), now); v != Drop {
		t.Fatalf("another client after the block: %v", v)
	}
	if v := c.Packet(ipv4(protoTCP, netip.MustParseAddrPort("10.201.0.9:5555"), serverEnd, tcpSYN, 1, nil), true, now); v != Pass {
		t.Fatalf("the prober's own connection: %v", v)
	}
	if v := tcpFlow(c, otherClient, clientHello(t, "x.test"), now.Add(61*time.Minute)); v != Pass {
		t.Fatalf("after BlockFor: %v", v)
	}
	if events := c.Events(); len(events) == 0 || events[0].Rule != "probe-then-block" {
		t.Fatalf("events %+v", events)
	}
}

type proberFunc func(context.Context, netip.AddrPort, FirstFlight, func(netip.AddrPort)) (bool, string)

func (f proberFunc) Probe(ctx context.Context, s netip.AddrPort, first FirstFlight, exempt func(netip.AddrPort)) (bool, string) {
	return f(ctx, s, first, exempt)
}

// httptestTLS runs an HTTPS site (HTTP/1.1) on loopback.
func httptestTLS(t testing.TB, cert tls.Certificate) netip.AddrPort {
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "site")
	})}
	go server.Serve(ln)
	t.Cleanup(func() { server.Close() })
	return netip.MustParseAddrPort(ln.Addr().String())
}

// FuzzCensor: any packet, in either direction, leaves the censor in one piece.
func FuzzCensor(f *testing.F) {
	f.Add(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1, []byte{22, 3, 1, 0, 5, 1, 0, 0, 1, 0}), true)
	f.Add(ipv4(protoUDP, clientEnd, serverEnd, 0, 0, []byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x41, 0}), true)
	f.Add([]byte{0x60, 0, 0, 0, 0, 8, 17, 64}, false)
	c := NewCensor(Rules{Whitelist: true, SNIAllow: []string{"a.test"}, QUICBlock: true, FET: true, ByteBudget: 100})
	f.Cleanup(c.Close)
	f.Fuzz(func(t *testing.T, pkt []byte, up bool) {
		c.Packet(pkt, up, time.Unix(0, 0))
		if len(c.flows) > maxFlows || len(c.order) > maxFlows {
			t.Fatalf("%d flows, %d in the ring", len(c.flows), len(c.order))
		}
		if s, ok := parse(pkt); ok && !s.fragmented {
			if s.proto == protoUDP {
				classifyUDP(s.payload)
			} else {
				classifyTCP(s.payload)
			}
		}
	})
}

// FuzzQUICInitial: the Initial decryptor and CRYPTO reassembly take any datagram.
func FuzzQUICInitial(f *testing.F) {
	f.Add(quicInitial(f, "seed.test"))
	f.Fuzz(func(t *testing.T, d []byte) {
		hello, err := quicClientHello(d)
		if err == nil && (len(hello) < 4 || hello[0] != 1) {
			t.Fatalf("returned %x", hello)
		}
		cryptoClientHello(d)
	})
}

// FuzzQUICFlight: reassembling a flight of datagrams never panics, keeps the first datagram as Raw, and reads an SNI
// only from a QUIC first datagram.
func FuzzQUICFlight(f *testing.F) {
	initial := quicInitial(f, "seed.test")
	f.Add(initial, initial[:len(initial)/2], []byte{})
	f.Fuzz(func(t *testing.T, a, b, c []byte) {
		if len(a) == 0 {
			return
		}
		got := classifyUDPFlight([][]byte{a, b, c})
		if !bytes.Equal(got.Raw, a) || (got.SNI != "" && got.Kind != QUIC) {
			t.Fatalf("flight read as %+v", got)
		}
	})
}

// TestFilter: the bridge adapter maps verdicts to (drop, reset), and the censor keeps no reference to pkt.
func TestFilter(t *testing.T) {
	c := NewCensor(Rules{Whitelist: true, Action: Reset})
	defer c.Close()
	filter := c.Filter()
	now := time.Unix(3000, 0)
	pkt := ipv4(protoTCP, clientEnd, serverEnd, tcpSYN, 1000, nil)
	if drop, reset := filter(pkt, true, now); drop || reset {
		t.Fatal("a SYN was filtered")
	}
	hello := clientHello(t, "x.test")
	pkt = ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1001, hello)
	if drop, _ := filter(pkt, true, now); drop {
		t.Fatal("TLS was dropped")
	}
	clear(pkt) // the bridge reuses its buffer
	if f := c.flows[flowKey{protoTCP, clientEnd, serverEnd}]; f == nil || f.first.SNI != "x.test" || !bytes.Equal(f.first.Raw, hello) {
		t.Fatal("the censor kept a reference to the bridge's buffer")
	}
	other := netip.MustParseAddrPort("10.201.0.1:40002")
	filter(ipv4(protoTCP, other, serverEnd, tcpSYN, 0, nil), true, now)
	if drop, reset := filter(ipv4(protoTCP, other, serverEnd, tcpACK, 1, randomBytes(64, 9)), true, now); !drop || !reset {
		t.Fatalf("other TCP: drop %v reset %v", drop, reset)
	}
}

// TestWhitelistAsReported: Bock et al.'s whitelister judges ports 53, 80 and 443 only and allows DNS, HTTP and HTTPS
// there; QUIC passes only in the labelled variant.
func TestWhitelistAsReported(t *testing.T) {
	now := time.Unix(4000, 0)
	c := NewCensor(Whitelister().Rules)
	defer c.Close()
	other := netip.MustParseAddrPort("10.201.0.2:8443")
	c.Packet(ipv4(protoTCP, clientEnd, other, tcpSYN, 1000, nil), true, now)
	if v := c.Packet(ipv4(protoTCP, clientEnd, other, tcpACK, 1001, randomBytes(100, 11)), true, now); v != Pass {
		t.Fatalf("other TCP to port 8443: %v", v)
	}
	dns := netip.MustParseAddrPort("10.201.0.2:53")
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 0, 0, 1, 0, 1}
	if v := c.Packet(ipv4(protoUDP, clientEnd, dns, 0, 0, query), true, now); v != Pass {
		t.Fatalf("a DNS query: %v", v)
	}
	if v := c.Packet(ipv4(protoUDP, clientEnd, serverEnd, 0, 0, quicInitial(t, "x.test")), true, now); v != Drop {
		t.Fatalf("QUIC on 443: %v", v)
	}
	q := NewCensor(WhitelisterQUIC().Rules)
	defer q.Close()
	if v := q.Packet(ipv4(protoUDP, clientEnd, serverEnd, 0, 0, quicInitial(t, "x.test")), true, now); v != Pass {
		t.Fatalf("QUIC on 443 in the QUIC variant: %v", v)
	}
}

// TestMidstreamFlowPasses: a TCP flow whose start the censor did not see is passed unjudged.
func TestMidstreamFlowPasses(t *testing.T) {
	c := NewCensor(Whitelister().Rules)
	defer c.Close()
	if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 5000, randomBytes(100, 12)), true, time.Unix(0, 0)); v != Pass {
		t.Fatalf("a flow without a SYN: %v", v)
	}
}

// TestCensorStateBounded: 100k flows, blocked endpoints and probe times stay within the censor's bounds, and the
// time-keyed maps shed expired entries.
func TestCensorStateBounded(t *testing.T) {
	c := NewCensor(Rules{FET: true, FETResidual: time.Second, ReprobeAfter: time.Second})
	defer c.Close()
	now := time.Unix(5000, 0)
	for i := range 100_000 {
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 40000)
		server := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 202, byte(i >> 8), byte(i)}), 443)
		elsewhere := netip.AddrPortFrom(server.Addr(), 8443) // not the endpoint the flows reach
		c.mu.Lock()
		c.blocked[elsewhere] = now.Add(time.Second)
		c.probed[elsewhere] = now
		c.mu.Unlock()
		c.Packet(ipv4(protoTCP, client, server, tcpSYN, 1, nil), true, now)
		c.Packet(ipv4(protoTCP, client, server, tcpACK, 2, randomBytes(64, uint64(i))), true, now) // FET: residual
		now = now.Add(time.Millisecond)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.flows) > maxFlows || len(c.order) > maxFlows {
		t.Fatalf("%d flows, %d in the ring", len(c.flows), len(c.order))
	}
	// Every entry lives one second, so at most about a second's worth (1000 at 1 ms apart) of each stays after
	// sweeps, plus whatever arrived since the last sweep.
	if len(c.evicted) > maxEvicted {
		t.Fatalf("%d evicted blocked flows remembered", len(c.evicted))
	}
	if total := len(c.blocked) + len(c.residual) + len(c.probed) + len(c.evicted); total > 3*(c.sweepAt+3000) || total > 80_000 {
		t.Fatalf("time-keyed maps hold %d entries (sweep at %d)", total, c.sweepAt)
	}
}

// quicSplitFlight returns a quic-go client's Initial datagrams for sni with the default (post-quantum) key share,
// whose ClientHello spans several datagrams.
func quicSplitFlight(t testing.TB, sni string) [][]byte {
	t.Helper()
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go quic.DialAddr(ctx, sink.LocalAddr().String(), &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	var flight [][]byte
	buf := make([]byte, 2048)
	for len(flight) < 4 {
		sink.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := sink.ReadFrom(buf)
		if err != nil {
			break
		}
		flight = append(flight, bytes.Clone(buf[:n]))
	}
	if len(flight) < 2 || !classifyUDP(flight[0]).HelloSplit {
		t.Fatalf("not a split hello: %d datagrams", len(flight))
	}
	return flight
}

// TestQUICReassemble: a QUIC block on a name sees a ClientHello split over Initials only when QUICReassemble is on;
// the reassembling flows are released once judged.
func TestQUICReassemble(t *testing.T) {
	flight := quicSplitFlight(t, "blocked.test")
	for _, reassemble := range []bool{false, true} {
		rules := QUICInitialBlock([]string{"blocked.test"}).Rules
		rules.QUICReassemble = reassemble
		c := NewCensor(rules)
		dropped := false
		for _, d := range flight {
			dropped = dropped || c.Packet(ipv4(protoUDP, clientEnd, serverEnd, 0, 0, d), true, time.Unix(0, 0)) != Pass
		}
		c.mu.Lock()
		reassembling := c.reassembling
		c.mu.Unlock()
		c.Close()
		if dropped != reassemble || reassembling != 0 {
			t.Fatalf("reassembling %v: dropped %v, %d flows still reassembling", reassemble, dropped, reassembling)
		}
	}
}

// TestReassemblingBounded: at most maxReassembling flows are reassembled at once; a flow beyond that is judged on
// its first datagram, and an evicted reassembling flow releases its place.
func TestReassemblingBounded(t *testing.T) {
	first := quicSplitFlight(t, "site.test")[0]
	rules := QUICInitialBlock([]string{"site.test"}).Rules
	rules.QUICReassemble = true
	c := NewCensor(rules)
	defer c.Close()
	for i := range maxReassembling + 100 {
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 204, byte(i >> 8), byte(i)}), 40000)
		c.Packet(ipv4(protoUDP, client, serverEnd, 0, 0, first), true, time.Unix(0, 0))
	}
	c.mu.Lock()
	if c.reassembling != maxReassembling {
		t.Fatalf("%d flows reassembling, want the cap %d", c.reassembling, maxReassembling)
	}
	c.mu.Unlock()
	for i := range maxFlows {
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 205, byte(i >> 8), byte(i)}), 40000)
		c.Packet(ipv4(protoTCP, client, serverEnd, tcpSYN, 1, nil), true, time.Unix(0, 0))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reassembling != 0 {
		t.Fatalf("after every reassembling flow was evicted, %d still counted", c.reassembling)
	}
}

// TestBlockSurvivesEviction (R3): a blocked flow pushed out of the flow table by a flood of new flows stays blocked;
// once silent for blockedFlowMemory it is forgotten.
func TestBlockSurvivesEviction(t *testing.T) {
	c := NewCensor(Whitelister().Rules)
	defer c.Close()
	now := time.Unix(5000, 0)
	if v := tcpFlow(c, clientEnd, randomBytes(100, 1), now); v == Pass {
		t.Fatal("a non-whitelisted protocol passed")
	}
	for i := range maxFlows + 10 {
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 203, byte(i >> 8), byte(i)}), uint16(1024+i>>16))
		c.Packet(ipv4(protoTCP, client, serverEnd, tcpSYN, 1, nil), true, now)
	}
	c.mu.Lock()
	_, tracked := c.flows[flowKey{client: clientEnd, server: serverEnd, proto: protoTCP}]
	c.mu.Unlock()
	if tracked {
		t.Fatal("the flood did not evict the blocked flow (the test proves nothing)")
	}
	now = now.Add(time.Minute)
	if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1101, randomBytes(100, 2)), true, now); v == Pass {
		t.Fatal("an evicted blocked flow passes after a flood")
	}
	// Past the memory counted from the eviction, but not from the last use: still blocked.
	now = now.Add(blockedFlowMemory - 30*time.Second)
	if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1151, randomBytes(100, 4)), true, now); v == Pass {
		t.Fatal("use did not refresh the memory of an evicted blocked flow")
	}
	now = now.Add(blockedFlowMemory)
	if v := c.Packet(ipv4(protoTCP, clientEnd, serverEnd, tcpACK, 1201, randomBytes(100, 3)), true, now); v != Pass {
		t.Fatalf("a blocked flow silent for %v is still remembered: %v", blockedFlowMemory, v)
	}
}

// FuzzSNI: a first flight classified as TLS starts with a handshake record, and its SNI appears in it verbatim.
func FuzzSNI(f *testing.F) {
	f.Add(clientHello(f, "seed.test"))
	f.Add([]byte{22, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		ff := classifyTCP(data)
		if ff.Kind != TLS {
			return
		}
		if data[0] != 22 {
			t.Fatalf("TLS without a handshake record: %x", data[:1])
		}
		if ff.SNI != "" && !bytes.Contains(data, []byte(ff.SNI)) {
			t.Fatalf("SNI %q not in the flight", ff.SNI)
		}
	})
}
