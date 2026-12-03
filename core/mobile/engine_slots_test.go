package mobile

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/ackthin"
	"github.com/yujielab/cuven-vpn/core/shield"
)

// slotLog records which slot saw which packet, in order. A packet is named by its UDP source port.
type slotLog struct {
	mu      sync.Mutex
	entries []string
}

func (l *slotLog) add(slot string, packet []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, slot+":"+packetName(packet))
}

func (l *slotLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.entries
	l.entries = nil
	return out
}

// packetName is the source port of an IPv4 UDP test packet, or its destination port for a reply, as digits.
func packetName(packet []byte) string {
	if len(packet) < 28 {
		return "?"
	}
	port := int(packet[20])<<8 | int(packet[21])
	if port == 443 {
		port = int(packet[22])<<8 | int(packet[23])
	}
	return strconv.Itoa(port)
}

// fakeShield intercepts, drops, diverts and drops inbound by source or destination port.
// fakeSegments is the synedit slot, logging what it sees.
type fakeSegments struct{ log *slotLog }

func (f fakeSegments) Outbound(packet []byte) { f.log.add("synedit-out", packet) }
func (f fakeSegments) Inbound(packet []byte)  { f.log.add("synedit-in", packet) }

type fakeShield struct {
	log                                  *slotLog
	intercept, drop, divert, dropInbound map[string]bool
}

func (s *fakeShield) Intercept(packet []byte) bool {
	s.log.add("intercept", packet)
	return s.intercept[packetName(packet)]
}

func (s *fakeShield) Outbound(packet []byte) shield.Verdict {
	s.log.add("outbound", packet)
	if s.drop[packetName(packet)] {
		return shield.Drop
	}
	return shield.Forward
}

func (s *fakeShield) Divert(packet []byte) bool {
	s.log.add("divert", packet)
	return s.divert[packetName(packet)]
}

func (s *fakeShield) Inbound(packet []byte) shield.Verdict {
	s.log.add("inbound", packet)
	if s.dropInbound[packetName(packet)] {
		return shield.Drop
	}
	return shield.Forward
}

// loggingTunnel logs what reaches the tunnel and replays queued inbound packets.
type loggingTunnel struct {
	*queueTunnel
	log *slotLog
}

func (l *loggingTunnel) WritePacket(packet []byte) error {
	l.log.add("tunnel", packet)
	return l.queueTunnel.WritePacket(packet)
}

const (
	slotLocal  = "198.18.0.7"
	slotRemote = "203.0.113.5"
)

func slotOut(port uint16) []byte {
	return testIPv4(slotLocal, slotRemote, protocolUDP, testUDP(port, 443, []byte("query")))
}

func slotReply(port uint16) []byte {
	return testIPv4(slotRemote, slotLocal, protocolUDP, testUDP(443, port, []byte("answer")))
}

func startSlotEngine(t *testing.T, policy packetPolicy, log *slotLog) (*Engine, *loggingTunnel) {
	t.Helper()
	engine, tun := NewEngine(), &loggingTunnel{queueTunnel: newQueueTunnel(), log: log}
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, policy, open); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Stop)
	return engine, tun
}

// TestOutboundSlotOrder checks the outbound order of ROADMAP16 decision 7 with the shield's slots filled: Intercept
// sees every packet first, the policy runs before the gates, and a gate's drop happens before connection tracking
// (its reply is not admitted in 高安全模式). synedit (D17-A5) sees what the gates passed; the ACK-thinning slot (X8)
// comes after tracking and passes everything.
func TestOutboundSlotOrder(t *testing.T) {
	log := &slotLog{}
	engine, _ := startSlotEngine(t, packetPolicy{blockPlainDNS: true, filterInbound: true}, log)
	engine.setShield(&fakeShield{log: log, intercept: map[string]bool{"1001": true}, drop: map[string]bool{"1003": true}})
	live := engine.current()
	live.ackthin = &ackthin.Thinner{}
	live.synedit = fakeSegments{log}
	live.flows = &flowDetector{trace: log.add}

	blocked := testIPv4(slotLocal, "127.0.0.1", protocolUDP, testUDP(1002, 443, []byte("query")))
	if err := engine.WriteBatch(encodeTestBatch(slotOut(1001), blocked, slotOut(1003), slotOut(1004), slotOut(1005))); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"intercept:1001",
		"intercept:1002",                  // then the policy drops it: the gates never see it
		"intercept:1003", "outbound:1003", // dropped by the gate: synedit never sees it
		"intercept:1004", "outbound:1004", "synedit-out:1004",
		"intercept:1005", "outbound:1005", "synedit-out:1005",
		"flows-out:1004", "flows-out:1005", // after tracking, on what the gates passed
		"tunnel:1004", "tunnel:1005",
	}
	if got := log.take(); !slices.Equal(got, want) {
		t.Fatalf("outbound slots:\n got %v\nwant %v", got, want)
	}
	// Tracking ran after the gates: 1003's reply is not admitted, 1004's is.
	for port, admitted := range map[uint16]bool{1001: false, 1003: false, 1004: true, 1005: true} {
		if got := live.admit(slotReply(port)); got != admitted {
			t.Errorf("reply to %d admitted %v, want %v", port, got, admitted)
		}
	}
}

// TestInboundSlotOrder checks the inbound order: the inbound filter first, then Divert, synedit (D17-A5), the flow
// detector, the shield's Inbound and the exemption rewrite last.
func TestInboundSlotOrder(t *testing.T) {
	log := &slotLog{}
	engine, tun := startSlotEngine(t, packetPolicy{blockPlainDNS: true, filterInbound: true}, log)
	if err := engine.WriteBatch(encodeTestBatch(slotOut(2001), slotOut(2002), slotOut(2003))); err != nil {
		t.Fatal(err)
	}
	engine.setShield(&fakeShield{log: log, divert: map[string]bool{"2001": true}, dropInbound: map[string]bool{"2002": true}})
	engine.current().synedit = fakeSegments{log}
	engine.current().flows = &flowDetector{trace: log.add}
	rewrite := func(packet []byte) { log.add("rewrite", packet) }
	engine.inbound.Store(&rewrite)
	log.take()

	for _, packet := range [][]byte{slotReply(2001), slotReply(2002), slotReply(2009), slotReply(2003)} {
		tun.inbound <- packet
	}
	batch, err := engine.ReadBatch()
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeTestBatch(t, batch); !slices.EqualFunc(got, [][]byte{slotReply(2003)}, bytes.Equal) {
		t.Fatalf("delivered %x", got)
	}
	want := []string{
		"divert:2001",
		"divert:2002", "synedit-in:2002", "flows-in:2002", "inbound:2002",
		// 2009 is unsolicited: the inbound filter drops it before any shield slot.
		"divert:2003", "synedit-in:2003", "flows-in:2003", "inbound:2003", "rewrite:2003",
	}
	if got := log.take(); !slices.Equal(got, want) {
		t.Fatalf("inbound slots:\n got %v\nwant %v", got, want)
	}
}

// TestWriteCore checks the core stack's path: no Intercept and no gates, but the policy and connection tracking.
func TestWriteCore(t *testing.T) {
	log := &slotLog{}
	engine, _ := startSlotEngine(t, packetPolicy{blockPlainDNS: true, filterInbound: true}, log)
	engine.setShield(&fakeShield{log: log, intercept: map[string]bool{"3001": true}, drop: map[string]bool{"3001": true}})
	blocked := testIPv4(slotLocal, "169.254.169.254", protocolUDP, testUDP(3002, 443, nil))
	if err := engine.writeCore([][]byte{slotOut(3001), blocked}); err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !slices.Equal(got, []string{"tunnel:3001"}) {
		t.Fatalf("core packets: %v", got)
	}
	if !engine.current().admit(slotReply(3001)) {
		t.Fatal("the core stack's flow was not tracked")
	}
	engine.Stop()
	if err := engine.writeCore([][]byte{slotOut(3001)}); err != errEngineInactive {
		t.Fatalf("writeCore after Stop: %v", err)
	}
}

// TestNoShieldPassesEverySlot checks that detaching the shield restores today's path.
func TestNoShieldPassesEverySlot(t *testing.T) {
	log := &slotLog{}
	engine, _ := startSlotEngine(t, packetPolicy{}, log)
	engine.setShield(&fakeShield{log: log, drop: map[string]bool{"4001": true}})
	engine.setShield(nil)
	if engine.shieldHooks() != nil {
		t.Fatal("hooks after setShield(nil)")
	}
	if err := engine.WriteBatch(encodeTestBatch(slotOut(4001))); err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !slices.Equal(got, []string{"tunnel:4001"}) {
		t.Fatalf("without a shield: %v", got)
	}
}

// TestPolicyDropsResolverAddresses checks DESIGN13 I7's policy line: packets to the resolver's addresses never
// enter the tunnel in any mode or from any origin, while the zero value drops nothing.
func TestPolicyDropsResolverAddresses(t *testing.T) {
	r4, r6 := netip.MustParseAddr("198.19.255.53"), netip.MustParseAddr("fd00:6375:7665:6e::53")
	udp := testUDP(50000, 53, make([]byte, 12))
	toResolver := [][]byte{
		testIPv4(slotLocal, r4.String(), protocolUDP, udp),
		testIPv6("fd12:3456:789a::2", r6.String(), protocolUDP, udp),
		testIPv6("fd12:3456:789a::2", "::ffff:198.19.255.53", protocolUDP, udp),
	}
	others := [][]byte{
		testIPv4(slotLocal, "198.19.255.54", protocolUDP, udp),
		testIPv4(slotLocal, "1.1.1.1", protocolUDP, testUDP(50000, 443, []byte("x"))),
		testIPv6("fd12:3456:789a::2", "fd00:6375:7665:6e::54", protocolUDP, testUDP(50000, 443, []byte("x"))),
	}
	resolver := newResolverAddresses(r4, r6)
	for _, policy := range []packetPolicy{{resolver: resolver}, {blockLAN: true, resolver: resolver}, {blockPlainDNS: true, filterInbound: true, resolver: resolver}} {
		for _, packet := range toResolver {
			for _, forwarded := range []bool{false, true} {
				if policy.allowsForwarded(packet, forwarded) {
					t.Fatalf("policy %+v allowed a packet to the resolver: %x", policy, packet)
				}
			}
		}
		for _, packet := range others[1:] {
			if !policy.blockLAN && !policy.allowsForwarded(packet, false) {
				t.Fatalf("policy %+v dropped %x", policy, packet)
			}
		}
	}
	none := &resolverAddresses{}
	for _, packet := range append(slices.Clone(toResolver), others...) {
		if none.drops(packet) {
			t.Fatalf("no resolver addresses, but dropped %x", packet)
		}
	}
	if newResolverAddresses(r6, r4) != (resolverAddresses{}) {
		t.Fatal("addresses of the wrong family were kept")
	}
	if !resolver.drops(toResolver[0]) || resolver.drops(others[0]) {
		t.Fatal("drops disagrees with the policy")
	}
}

// TestWriteBatchDoesNotAllocate keeps the outbound path free of allocations with every slot in place, with and
// without a shield: the packet array of a batch stays on the stack.
func TestWriteBatchDoesNotAllocate(t *testing.T) {
	batch := encodeTestBatch(slotOut(5001), slotOut(5002), slotOut(5003))
	for _, withShield := range []bool{false, true} {
		engine, _ := startSlotEngine(t, packetPolicy{blockPlainDNS: true, filterInbound: true}, &slotLog{})
		engine.current().tunnel = &discardTunnel{}
		if withShield {
			engine.setShield(passShield{})
		}
		if allocs := testing.AllocsPerRun(100, func() { _ = engine.WriteBatch(batch) }); allocs != 0 {
			t.Fatalf("shield %v: %v allocations per WriteBatch", withShield, allocs)
		}
	}
}

// passShield forwards everything without logging.
type passShield struct{}

func (passShield) Intercept([]byte) bool          { return false }
func (passShield) Outbound([]byte) shield.Verdict { return shield.Forward }
func (passShield) Divert([]byte) bool             { return false }
func (passShield) Inbound([]byte) shield.Verdict  { return shield.Forward }
