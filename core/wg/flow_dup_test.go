package wg

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// dupTestTCP and dupTestUDP return IPv4 packets of size bytes from makeTestPacket, made into a TCP packet with
// flags, or a UDP packet to port whose payload starts with first.
func dupTestTCP(size int, flags byte) []byte {
	p := makeTestPacket("192.0.2.2", "198.51.100.8", size)
	p[9] = 6
	p[20+12] = 5 << 4
	p[20+13] = flags
	return p
}

func dupTestUDP(size int, port uint16, first byte) []byte {
	p := makeTestPacket("192.0.2.2", "198.51.100.8", size)
	binary.BigEndian.PutUint16(p[22:24], port)
	p[28] = first
	return p
}

func TestFlowStartPacket(t *testing.T) {
	for _, c := range []struct {
		name   string
		packet []byte
		want   bool
	}{
		{"SYN", dupTestTCP(60, 0x02), true},
		{"SYN-ACK", dupTestTCP(60, 0x12), false},
		{"ACK", dupTestTCP(60, 0x10), false},
		{"DNS over UDP", dupTestUDP(80, 53, 0), true},
		{"QUIC Initial", dupTestUDP(28+1200, 443, 0xc3), true},
		{"QUIC Initial, short", dupTestUDP(28+600, 443, 0xc3), false},
		{"QUIC Handshake type", dupTestUDP(28+1200, 443, 0xe3), false},
		{"QUIC short header", dupTestUDP(28+1200, 443, 0x43), false},
		{"other UDP", dupTestUDP(200, 4242, 0), false},
		{"IPv6 UDP to 53", func() []byte {
			p := makeTestPacket("2001:db8::2", "2001:db8::8", 100)
			binary.BigEndian.PutUint16(p[42:44], 53)
			return p
		}(), true},
		{"garbage", []byte{0x45, 1, 2}, false},
	} {
		if got := flowStartPacket(c.packet); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// dupHarness runs a duplicator whose copies are recorded at once instead of after the spacing.
type dupHarness struct {
	d      *flowDuplicator
	mu     sync.Mutex
	copies [][]byte
}

func newDupHarness(enabled bool) *dupHarness {
	h := &dupHarness{}
	h.d = newFlowDuplicator(1280, func() bool { return enabled }, func(m []byte) {
		h.mu.Lock()
		h.copies = append(h.copies, m)
		h.mu.Unlock()
	})
	h.d.after = func(_ time.Duration, f func()) { f() }
	return h
}

func (h *dupHarness) taken() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([][]byte(nil), h.copies...)
}

// wgTransport returns a fake transport message as wireguard-go would send for an inner packet of n bytes.
func wgTransport(d *flowDuplicator, n int, tag byte) []byte {
	m := make([]byte, d.wireLen(n))
	m[0] = wgTypeTransport
	m[len(m)-1] = tag
	return m
}

// TestFlowDuplicatorMatches: copies go to handshakes and to the transport messages of flow-start packets, matched
// in order and by length, never to keepalives or ordinary packets; a packet wireguard-go dropped resynchronizes.
func TestFlowDuplicatorMatches(t *testing.T) {
	h := newDupHarness(true)
	d := h.d
	plain, syn, dns := makeTestPacket("192.0.2.2", "198.51.100.8", 1000), dupTestTCP(60, 0x02), dupTestUDP(90, 53, 0)
	dropped := makeTestPacket("192.0.2.2", "198.51.100.8", 500)
	for _, p := range [][]byte{plain, dropped, syn, plain, dns} {
		d.noteInner(p)
	}
	initiation := make([]byte, 148)
	initiation[0] = wgTypeInitiation
	keepalive := make([]byte, wgTransportExtra)
	keepalive[0] = wgTypeTransport
	// wireguard-go dropped the 500-byte packet: the SYN's message follows the first plain one.
	d.outbound([][]byte{initiation, wgTransport(d, len(plain), 1), keepalive, wgTransport(d, len(syn), 2)})
	d.outbound([][]byte{wgTransport(d, len(plain), 3), wgTransport(d, len(dns), 4)})
	got := h.taken()
	if len(got) != 3 || got[0][0] != wgTypeInitiation || got[1][len(got[1])-1] != 2 || got[2][len(got[2])-1] != 4 {
		t.Fatalf("copies of %d messages: %v", len(got), func() (tags []byte) {
			for _, m := range got {
				tags = append(tags, m[len(m)-1])
			}
			return
		}())
	}
	if d.count != 0 {
		t.Fatalf("%d entries left", d.count)
	}
}

// TestFlowDuplicatorBudget: copies stop at the allowance plus dupShare of the bytes sent, and nothing is copied
// while the carrier is not HTTPS/3.
func TestFlowDuplicatorBudget(t *testing.T) {
	h := newDupHarness(true)
	initiation := make([]byte, 1000)
	initiation[0] = wgTypeInitiation
	for range 100 {
		h.d.outbound([][]byte{initiation})
	}
	n := len(h.taken())
	if want := (dupAllowance + int(dupShare*100*1000)) / 1000; n < want-1 || n > want {
		t.Fatalf("%d copies of 100 1000-byte messages, want about %d", n, want)
	}
	off := newDupHarness(false)
	off.d.noteInner(dupTestTCP(60, 0x02))
	off.d.outbound([][]byte{initiation, wgTransport(off.d, 60, 1)})
	if len(off.taken()) != 0 {
		t.Fatal("copies while not on HTTPS/3")
	}
}

// TestFlowDuplicatorTail: the last data message of a burst is copied once after dupTailGap of silence, not when
// more follows, and not when it was already copied as a flow start.
func TestFlowDuplicatorTail(t *testing.T) {
	h := newDupHarness(true)
	d := h.d
	plain := makeTestPacket("192.0.2.2", "198.51.100.8", 300)
	d.noteInner(plain)
	d.noteInner(plain)
	d.outbound([][]byte{wgTransport(d, len(plain), 1)})
	d.outbound([][]byte{wgTransport(d, len(plain), 2)}) // resets the tail timer
	time.Sleep(4 * dupTailGap)
	got := h.taken()
	if len(got) != 1 || got[0][len(got[0])-1] != 2 {
		t.Fatalf("tail copies: %d", len(got))
	}
	d.noteInner(dupTestTCP(60, 0x02))
	d.outbound([][]byte{wgTransport(d, 60, 3)})
	time.Sleep(4 * dupTailGap)
	if got := h.taken(); len(got) != 2 {
		t.Fatalf("a flow start was copied again as a tail: %d copies", len(got))
	}
	d.stop()
}

// TestFlowDuplicationOnce is LOSSY-E's end-to-end check over a real relay and WireGuard server on HTTPS/3: with
// the switch on, a SYN, a DNS query and a burst tail are each sent twice (FlowDuplicates counts the copies) and each
// reaches the server's inner stack exactly once; WireGuard's replay window drops the copies.
func TestFlowDuplicationOnce(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.FlowDuplication = true
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
	before := client.FlowDuplicates()
	packets := [][]byte{dupTestTCP(60, 0x02), dupTestUDP(90, 53, 0), makeTestPacket(itestClient, itestServer, 700)}
	for i, p := range packets {
		p[len(p)-1] = byte(i)
		if err := client.WritePacket(p); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]int{}
	deadline := time.After(time.Second)
collect:
	for {
		select {
		case got := <-env.server.tun.egress:
			seen[string(got)]++
		case <-deadline:
			break collect
		}
	}
	for i, p := range packets {
		if seen[string(p)] != 1 {
			t.Fatalf("packet %d reached the server %d times", i, seen[string(p)])
		}
	}
	if copies := client.FlowDuplicates() - before; copies < 3 {
		t.Fatalf("%d copies sent, want at least 3 (SYN, DNS, tail)", copies)
	}
	itestOpenUntilEnd(t, client)
}

// TestFlowDuplicationRelayDirection: a relay with -flow-duplication (offer dup) copies the flow-start messages it
// sends to a client that asked (its FlowDuplication switch), and each still reaches the client's inner stack once;
// a client that did not ask gets no copies.
func TestFlowDuplicationRelayDirection(t *testing.T) {
	for _, asked := range []bool{true, false} {
		env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
			Offer: cuventransport.NegSetOf(cuventransport.NegDup)}}, cuventransport.HTTPS3Options{})
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.FlowDuplication = asked
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
		time.Sleep(3 * cuventransport.FlowDupIdle)
		before := cuventransport.FlowDupCopies.Load()
		var down [][]byte
		for i := range 3 {
			p := makeTestPacket(itestServer, itestClient, 300+100*i)
			p[len(p)-1] = byte(i)
			down = append(down, p)
			if err := env.server.tun.inject(p); err != nil {
				t.Fatal(err)
			}
		}
		seen := map[string]int{}
		deadline := time.After(time.Second)
	collect:
		for {
			readCtx, stop := context.WithTimeout(ctx, 50*time.Millisecond)
			got, err := client.ReadPacket(readCtx)
			stop()
			if err == nil {
				seen[string(got)]++
			}
			select {
			case <-deadline:
				break collect
			default:
			}
		}
		for i, p := range down {
			if seen[string(p)] != 1 {
				t.Fatalf("asked %v: packet %d reached the client %d times", asked, i, seen[string(p)])
			}
		}
		copies := cuventransport.FlowDupCopies.Load() - before
		if asked && copies < 2 || !asked && copies != 0 {
			t.Fatalf("asked %v: the relay sent %d copies (want ≥ 2 when asked: the idle start and the tail; 0 otherwise)", asked, copies)
		}
		cancel()
	}
}
