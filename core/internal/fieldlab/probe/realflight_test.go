//go:build fieldlab && advlab

package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// capture sits in front of a relay on one TCP+UDP port pair and keeps what clients send first: the first TCP
// connection's first bytes (up to 16 KiB) and the first datagrams from the first UDP client (up to 16), in order.
type capture struct {
	addr netip.AddrPort
	mu   sync.Mutex
	tcp  []byte
	udp  [][]byte
}

func (c *capture) tcpFlight() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.tcp)
}

func (c *capture) udpFlight() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.udp))
	for i, d := range c.udp {
		out[i] = bytes.Clone(d)
	}
	return out
}

func startCapture(t *testing.T, relay netip.AddrPort) *capture {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	c := &capture{addr: netip.MustParseAddrPort(tcp.Addr().String())}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	go func() { // TCP
		first := true
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			record := first
			first = false
			go func() {
				defer conn.Close()
				up, err := net.Dial("tcp4", relay.String())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { io.Copy(conn, up); conn.Close() }()
				buf := make([]byte, 32<<10)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if record {
							c.mu.Lock()
							c.tcp = append(c.tcp, buf[:min(n, 16<<10-len(c.tcp))]...)
							c.mu.Unlock()
						}
						if _, err := up.Write(buf[:n]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	go func() { // UDP
		var mu sync.Mutex
		backends := map[netip.AddrPort]*net.UDPConn{}
		var firstClient netip.AddrPort
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			mu.Lock()
			if !firstClient.IsValid() {
				firstClient = from
			}
			if from == firstClient {
				c.mu.Lock()
				if len(c.udp) < 16 {
					c.udp = append(c.udp, bytes.Clone(buf[:n]))
				}
				c.mu.Unlock()
			}
			b := backends[from]
			if b == nil {
				b, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relay))
				if err != nil {
					mu.Unlock()
					continue
				}
				backends[from] = b
				t.Cleanup(func() { b.Close() })
				go func(b *net.UDPConn, client netip.AddrPort) {
					back := make([]byte, 65535)
					for {
						n, err := b.Read(back)
						if err != nil {
							return
						}
						udp.WriteToUDPAddrPort(back[:n], client)
					}
				}(b, from)
			}
			mu.Unlock()
			b.Write(buf[:n])
		}
	}()
	return c
}

// freeUDPPort returns a UDP port free on loopback now.
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

// realFlights runs Solomon's client core (core/wg.Open, what the app runs, through fieldlab.SolomonClient) once
// over carrier against a relay with opts, proves the tunnel carries data, and returns what the client sent first,
// as the capture saw it, with the relay's address.
func realFlights(t *testing.T, setup *fieldlab.WGSetup, opts cuventransport.HTTPS3Options, carrier wg.Carrier) (*capture, netip.AddrPort) {
	t.Helper()
	cert, err := tls.X509KeyPair([]byte(setup.CertPEM), []byte(setup.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(setup.RelayKey)
	relay := startShapeKeyed(t, cert, key, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), setup.WGPort), opts)
	cap := startCapture(t, relay)
	s := *setup
	s.Endpoint = cap.addr.String()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stack, closeClient, err := fieldlab.SolomonClient(ctx, &s, fieldlab.SolomonOptions{Carriers: []wg.Carrier{carrier}})
	if err != nil {
		t.Fatalf("%v: the client did not open: %v", carrier, err)
	}
	defer closeClient()
	conn, err := stack.Dial(ctx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
	if err != nil {
		t.Fatalf("%v: no connection through the tunnel: %v", carrier, err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte{0}) // ServeBulk sends on request; any byte is enough to see data come back
	if _, err := io.ReadAtLeast(conn, make([]byte, 1024), 1024); err != nil {
		t.Fatalf("%v: the tunnel carried no data: %v", carrier, err)
	}
	conn.Close()
	return cap, relay
}

// checkReassembly feeds the real QUIC flight to a QUIC Initial block on sni, as the GFW model (first datagram
// only) and as the reassembling upper bound: the model must pass every datagram, the upper bound must read the name
// and drop the flow.
func checkReassembly(t *testing.T, shape string, datagrams [][]byte, sni string) {
	t.Helper()
	if sni == "" {
		t.Errorf("%s: a reassembling censor read no SNI from the real flight", shape)
		return
	}
	for _, reassemble := range []bool{false, true} {
		rules := QUICInitialBlock([]string{sni}).Rules
		rules.QUICReassemble = reassemble
		c := NewCensor(rules)
		dropped := false
		for _, d := range datagrams {
			if c.Packet(ipv4(protoUDP, clientEnd, serverEnd, 0, 0, d), true, time.Unix(0, 0)) != Pass {
				dropped = true
			}
		}
		c.Close()
		if dropped != reassemble {
			t.Errorf("%s: a QUIC block on %q, reassembling %v: dropped %v", shape, sni, reassemble, dropped)
		}
	}
}

// startShapeKeyed is startShape with a given relay key and WireGuard upstream.
func startShapeKeyed(t *testing.T, cert tls.Certificate, key []byte, upstream netip.AddrPort, opts cuventransport.HTTPS3Options) netip.AddrPort {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg,
			cuventransport.RelayConfig{Key: key, Upstream: upstream, MaxPeersPerIP: 64}, opts)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return netip.MustParseAddrPort(tcp.Addr().String())
}

// TestSolomonRealFlights (PROBE-6, R3's IMPORTANT 1): Solomon's real client core connects to each relay shape over
// the HTTPS/3 and the TCP carrier; its genuine first flights (the TCP carrier's first bytes, the QUIC carrier's
// first datagrams) are captured and replayed: through the lab conformance prober (as the GFW model would after
// seeing the flow) and as FlightReplay probes, whose transcripts are recorded. This is the replay test Alice et al.
// describe, on the genuine authenticated first payload.
//
// Mirage strict is not among the shapes: today's client core sends no Mirage token (no caller in core/wg sets
// chrometls' ClientRandom), so Mirage strict refuses its TCP carrier (the relay answers 404); compat, which routes
// nothing differently, is the shape a relay runs until compat shows every key covered (handoff, X4).
//
// QUIC: the censor models the GFW and reads the first datagram only (Zohaib et al.), and Solomon's ClientHello
// spans 3 Initials (the post-quantum key share), so its SNI is not read: HelloSplit. A reassembling censor would read
// the relay's name; the upper-bound variant (GFWReassembling, Rules.QUICReassemble) is run on the real flight here and
// must read it and block on it, while the GFW model must not.
//
// QUIC replays: the prober's and FlightReplay's run after the client has closed, one after the other on the same
// connection ID, so the second meets the state the first left (FlightReplay: an Initial ACK; the prober: silence).
// The conditions are recorded on their own, each on fresh servers, by TestQUICReplayConditions.
//
// Stated limits: the client's first connection carries no 0-RTT (it holds no ticket yet; REL-1b's early data,
// with its coalesced WireGuard initiation, needs a resumed connection and the relay's -early-data, not on dev);
// the prober replays from loopback, not through the bridge.
func TestSolomonRealFlights(t *testing.T) {
	setup, err := fieldlab.NewWGSetup()
	if err != nil {
		t.Fatal(err)
	}
	setup.WGPort = freeUDPPort(t)
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan struct{})
	served := make(chan error, 1)
	go func() { served <- fieldlab.ServeWireGuard(ctx, setup, false, func() { close(ready) }) }()
	t.Cleanup(func() { cancel(); <-served })
	select {
	case <-ready:
	case err := <-served:
		t.Fatalf("the WireGuard server did not start: %v", err)
	}
	shapes := []struct {
		name string
		opts func(t *testing.T) cuventransport.HTTPS3Options
	}{
		{"no decoy (the default install)", func(*testing.T) cuventransport.HTTPS3Options { return cuventransport.HTTPS3Options{} }},
		{"static decoy, persona", func(t *testing.T) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t)}
		}},
		{"static decoy, Mirage compat", func(t *testing.T) cuventransport.HTTPS3Options {
			return cuventransport.HTTPS3Options{DecoyDir: siteDir(t), Mirage: cuventransport.MirageCompat}
		}},
	}
	prober := &ConformanceProber{Wait: time.Second, Seed: 1}
	var report strings.Builder
	for _, shape := range shapes {
		for _, carrier := range []wg.Carrier{wg.CarrierTCP, wg.CarrierHTTPS3} {
			cap, relay := realFlights(t, setup, shape.opts(t), carrier)
			var first FirstFlight
			var replay advprobe.Transcript
			target := advprobe.Target{TCP: relay.String(), UDP: relay.String()}
			if carrier == wg.CarrierTCP {
				flight := cap.tcpFlight()
				first = classifyTCP(flight)
				replay = FlightReplay("replay", "tcp", flight).Run(t.Context(), target)
			} else {
				datagrams := cap.udpFlight()
				if len(datagrams) == 0 {
					t.Fatalf("%s: no datagram captured", shape.name)
				}
				first = classifyUDP(datagrams[0])
				replay = FlightReplay("replay", "udp", datagrams[0]).Run(t.Context(), target)
				reassembled := classifyUDPFlight(datagrams)
				fmt.Fprintf(&report, "%-30s %-6v a reassembling censor reads SNI %q from %d datagrams\n",
					shape.name, carrier, reassembled.SNI, len(datagrams))
				if first.HelloSplit {
					checkReassembly(t, shape.name, datagrams, reassembled.SNI)
				}
			}
			if first.Kind != TLS && first.Kind != QUIC {
				t.Errorf("%s over %v: the real first flight classified as %v", shape.name, carrier, first.Kind)
				continue
			}
			judged, why := prober.Probe(t.Context(), relay, first, nil)
			fmt.Fprintf(&report, "%-30s %-6v flight %-4v (%5d B, SNI %q, hello split %-5v)  replay answer %-22q judged a proxy=%-5v %s\n",
				shape.name, carrier, first.Kind, len(first.Raw), first.SNI, first.HelloSplit, replay["answer"], judged, why)
			if judged {
				t.Errorf("%s over %v: the replayed real flight was judged a proxy: %s", shape.name, carrier, why)
			}
		}
	}
	t.Logf("real Solomon client flights, replayed:\n%s", report.String())
}
