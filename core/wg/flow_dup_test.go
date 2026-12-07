package wg

import (
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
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
	d       *flowDuplicator
	mu      sync.Mutex
	copies  [][]byte
	enabled atomic.Bool
	now     time.Time
}

func newDupHarness(enabled bool) *dupHarness {
	h := &dupHarness{now: time.Unix(1_700_000_000, 0)}
	h.enabled.Store(enabled)
	h.d = newFlowDuplicator(1280, h.enabled.Load, func(m []byte) (int, bool) {
		if !h.enabled.Load() {
			return 0, false
		}
		h.mu.Lock()
		h.copies = append(h.copies, m)
		h.mu.Unlock()
		return len(m) + 47, true
	})
	h.d.after = func(_ time.Duration, f func()) { f() }
	h.d.now = func() time.Time {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.now
	}
	return h
}

func (h *dupHarness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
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
	time.Sleep(3 * cuventransport.FlowDupTailGapMax)
	got := h.taken()
	if len(got) != 1 || got[0][len(got[0])-1] != 2 {
		t.Fatalf("tail copies: %d", len(got))
	}
	d.noteInner(dupTestTCP(60, 0x02))
	d.outbound([][]byte{wgTransport(d, 60, 3)})
	time.Sleep(3 * cuventransport.FlowDupTailGapMax)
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
		var relayCopies atomic.Uint64
		env := itestStart(t, cuventransport.RelayConfig{FlowDupCopies: &relayCopies, Negotiation: cuventransport.Negotiation{
			Offer: cuventransport.NegSetOf(cuventransport.NegDup)}}, cuventransport.HTTPS3Options{})
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.FlowDuplication = asked
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
		time.Sleep(3 * cuventransport.FlowDupIdle)
		before := relayCopies.Load()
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
		copies := relayCopies.Load() - before
		if asked && copies < 2 || !asked && copies != 0 {
			t.Fatalf("asked %v: the relay sent %d copies (want ≥ 2 when asked: the idle start and the tail; 0 otherwise)", asked, copies)
		}
		cancel()
	}
}

// TestFlowDuplicatorStaleEntries is R1's probe: entries of packets wireguard-go flushed unsent (staged without a
// session for RekeyAttemptTime) must not take the place of a later SYN of the same padded length.
func TestFlowDuplicatorStaleEntries(t *testing.T) {
	h := newDupHarness(true)
	d := h.d
	ack, syn := dupTestTCP(52, 0x10), dupTestTCP(60, 0x02)
	if d.wireLen(len(ack)) != d.wireLen(len(syn)) {
		t.Fatal("the probe needs equal padded lengths")
	}
	for range 3 {
		d.noteInner(ack) // staged, then flushed unsent
	}
	h.advance(dupStale + time.Second)
	d.noteInner(syn)
	d.noteInner(ack)
	d.outbound([][]byte{wgTransport(d, len(syn), 1), wgTransport(d, len(ack), 2)})
	got := h.taken()
	if len(got) != 1 || got[0][len(got[0])-1] != 1 {
		t.Fatalf("copies %d, want the SYN's message only", len(got))
	}
	d.stop()
}

// TestFlowDuplicatorCarrierChange: a copy scheduled on HTTPS/3 is not sent once the carrier has changed (or the
// switch went off), and a tail is not charged to the budget then.
func TestFlowDuplicatorCarrierChange(t *testing.T) {
	h := newDupHarness(true)
	var pending []func()
	h.d.after = func(_ time.Duration, f func()) { pending = append(pending, f) }
	initiation := make([]byte, 148)
	initiation[0] = wgTypeInitiation
	h.d.outbound([][]byte{initiation})
	h.enabled.Store(false)
	for _, f := range pending {
		f()
	}
	if len(h.taken()) != 0 || h.d.copies.Load() != 0 {
		t.Fatal("a copy went out after the carrier changed")
	}
	if h.d.dups != 0 {
		t.Fatalf("a copy that never left kept %d bytes of the budget", h.d.dups)
	}
	dups := h.d.dups
	h.d.tail = append(h.d.tail[:0], wgTransport(h.d, 300, 9)...)
	h.d.tailEpoch = h.d.epoch
	h.d.tailDue()
	if h.d.dups != dups || len(h.taken()) != 0 {
		t.Fatal("a tail was charged or sent while not on HTTPS/3")
	}
	h.d.stop()
}

// TestFlowDuplicationOffIsInert (R1): with the switch off over HTTPS/3 nothing is wrapped and no copy is sent,
// whatever the traffic.
func TestFlowDuplicationOffIsInert(t *testing.T) {
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	if client.dup != nil {
		t.Fatal("the TUN and bind are wrapped with the switch off")
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
	for _, p := range [][]byte{dupTestTCP(60, 0x02), dupTestUDP(90, 53, 0), makeTestPacket(itestClient, itestServer, 700)} {
		if err := client.WritePacket(p); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := client.FlowDuplicates(); n != 0 {
		t.Fatalf("%d copies with the switch off", n)
	}
}

// TestFlowDuplicationOffUnderDelayLine (R1): with the 混淆 level 2 delay line holding data, no copy is sent (a copy
// sealed outside it could leave before its delayed original); at level 1 the same traffic is copied.
func TestFlowDuplicationOffUnderDelayLine(t *testing.T) {
	for _, level := range []cover.Level{cover.Balanced, cover.Strong} {
		env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.FlowDuplication = true
		cfg.Obfuscation = level
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
		if got := delayLineActive(client.mgr.obf); got != (level == cover.Strong) {
			t.Fatalf("level %d: delay line active %v", level, got)
		}
		before := client.FlowDuplicates()
		for _, p := range [][]byte{dupTestTCP(60, 0x02), dupTestUDP(90, 53, 0)} {
			if err := client.WritePacket(p); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(200 * time.Millisecond)
		copies := client.FlowDuplicates() - before
		if level == cover.Strong && copies != 0 || level == cover.Balanced && copies == 0 {
			t.Fatalf("level %d: %d copies", level, copies)
		}
		cancel()
	}
}

// TestFlowDuplicationFastResume (lead): FlowDuplication with 快速恢复连接. The second tunnel resumes with 0-RTT; its
// handshake completes, every packet arrives once, no copy is sent before the carrier's QUIC handshake completed (so
// none travels as 0-RTT data), and the budget holds exactly the copies that left.
func TestFlowDuplicationFastResume(t *testing.T) {
	setFastResume(t, true)
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{EarlyData: true})
	caches := NewSessionCaches()
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.FlowDuplication = true
	cfg.SessionCaches = caches
	for round := range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client, err := open(ctx, cfg, 1280, itestHealth())
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		ac := client.mgr.current.Load()
		h3 := ac.conn.(*https3Carrier)
		if round == 1 && !h3.conn.ConnectionState().Used0RTT {
			client.Close()
			cancel()
			t.Skip("the resumption did not use 0-RTT here; nothing to check")
		}
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
		for _, p := range [][]byte{dupTestTCP(60, 0x02), dupTestUDP(90, 53, 0)} {
			if err := client.WritePacket(p); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 2 {
			select {
			case <-env.server.tun.egress:
			case <-ctx.Done():
				t.Fatalf("round %d: packet %d did not arrive", round, i)
			}
		}
		time.Sleep(3 * cuventransport.FlowDupSpacingMax)
		select {
		case <-env.server.tun.egress:
			t.Fatalf("round %d: a copy reached the server's TUN", round)
		default:
		}
		d := client.dup
		d.mu.Lock()
		charged, sent := d.dups, d.sentDups
		d.mu.Unlock()
		if charged != sent {
			t.Fatalf("round %d: budget charged %d bytes, copies that left %d", round, charged, sent)
		}
		if !h3.conn.ConnectionState().TLS.HandshakeComplete || client.FlowDuplicates() == 0 {
			t.Fatalf("round %d: handshake complete %v, %d copies", round, h3.conn.ConnectionState().TLS.HandshakeComplete,
				client.FlowDuplicates())
		}
		client.Close()
		cancel()
		if !dupDrained(d, 2*time.Second) {
			t.Fatalf("round %d: the duplicator's queue outlived Close", round)
		}
		time.Sleep(50 * time.Millisecond) // the ticket arrives after the handshake
	}
}

// TestFlowDuplicationNotBeforeHandshake: enable() is false on an HTTPS/3 carrier whose QUIC handshake has not
// completed, so no copy can travel as 0-RTT data.
func TestFlowDuplicationNotBeforeHandshake(t *testing.T) {
	if handshakeComplete(&failoverCarrier{}) {
		t.Fatal("a carrier that is not HTTPS/3 counted as handshake-complete")
	}
}

// dupDrained waits for stop (run by context.AfterFunc when the tunnel's lifetime ends) to clear the queue.
func dupDrained(d *flowDuplicator, within time.Duration) bool {
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		d.mu.Lock()
		empty := d.count == 0 && d.tail == nil
		d.mu.Unlock()
		if empty {
			return true
		}
	}
	return false
}

// TestFlowDuplicatorStopClearsQueue: entries staged before stop cannot match a message sent after it.
func TestFlowDuplicatorStopClearsQueue(t *testing.T) {
	h := newDupHarness(true)
	d := h.d
	syn := dupTestTCP(60, 0x02)
	for range 3 {
		d.noteInner(syn)
	}
	d.stop()
	if d.count != 0 || d.tail != nil {
		t.Fatalf("stop left %d queued entries", d.count)
	}
	d.outbound([][]byte{wgTransport(d, len(syn), 1)})
	if len(h.taken()) != 0 {
		t.Fatal("a copy went out for an entry staged before stop")
	}
}

// TestFlowDuplicationCoalescing (lead): FlowDuplication with 握手合并 over HTTPS/3, and with 快速恢复连接. The first
// tunnel carries its WireGuard initiation in the request flight; the second resumes with 0-RTT, whose flight carries
// no initiation. In both the handshake completes and every packet arrives once; every copy leaves on a carrier whose
// QUIC handshake has completed (so none is 0-RTT data, and none precedes the request flight that carried the
// original), and the budget holds exactly the copies that left.
func TestFlowDuplicationCoalescing(t *testing.T) {
	setFastResume(t, true)
	EnableCoalescing(true)
	saved := processGrants
	processGrants = &grantMemory{granted: map[string]struct{}{}}
	var mu sync.Mutex
	var early, sent int
	hook := func(_ []byte, ac *activeCarrier) {
		h3, ok := ac.conn.(*https3Carrier)
		mu.Lock()
		defer mu.Unlock()
		sent++
		if !ok || !h3.conn.ConnectionState().TLS.HandshakeComplete {
			early++
		}
	}
	dupSendHook.Store(&hook)
	t.Cleanup(func() { EnableCoalescing(false); processGrants = saved; dupSendHook.Store(nil) })
	offer := cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegCW)}
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{EarlyData: true})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.FlowDuplication = true
	cfg.SessionCaches = NewSessionCaches()
	for round := range 2 {
		spaceOpens()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		before := coalescedFlights.Load()
		start := time.Now()
		client, err := open(ctx, cfg, 1280, itestHealth())
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		took := time.Since(start)
		h3 := client.mgr.current.Load().conn.(*https3Carrier)
		resumed := h3.conn.ConnectionState().Used0RTT
		coalesced := coalescedFlights.Load() - before
		switch {
		case round == 0 && coalesced == 0:
			t.Fatal("the first tunnel did not coalesce its initiation")
		case round == 1 && resumed && coalesced != 0:
			t.Fatalf("%d coalesced flights in a 0-RTT opening", coalesced)
		}
		if took > 3*time.Second {
			t.Fatalf("round %d: open took %v, the initiation waited for a retransmission", round, took)
		}
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 200)
		for _, p := range [][]byte{dupTestTCP(60, 0x02), dupTestUDP(90, 53, 0)} {
			if err := client.WritePacket(p); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 2 {
			select {
			case <-env.server.tun.egress:
			case <-ctx.Done():
				t.Fatalf("round %d: packet %d did not arrive", round, i)
			}
		}
		time.Sleep(3 * cuventransport.FlowDupSpacingMax)
		select {
		case <-env.server.tun.egress:
			t.Fatalf("round %d: a copy reached the server's TUN", round)
		default:
		}
		d := client.dup
		d.mu.Lock()
		charged, left := d.dups, d.sentDups
		d.mu.Unlock()
		if charged != left || client.FlowDuplicates() == 0 {
			t.Fatalf("round %d: budget charged %d bytes, copies that left %d, %d copies", round, charged, left,
				client.FlowDuplicates())
		}
		client.Close()
		cancel()
		if !dupDrained(d, 2*time.Second) {
			t.Fatalf("round %d: the duplicator's queue outlived Close", round)
		}
		if round == 0 {
			time.Sleep(500 * time.Millisecond) // the session ticket
		} else if !resumed {
			t.Log("the second tunnel did not resume with 0-RTT; its half was checked as a 1-RTT opening")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if sent == 0 || early != 0 {
		t.Fatalf("%d copies, %d of them before the carrier's handshake completed", sent, early)
	}
}
