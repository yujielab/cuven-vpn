package mobile

import (
	"context"
	"encoding/binary"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/rometest"
)

// tcpPacket is an IPv4 TCP segment from src to dst with flags (no payload).
func tcpPacket(src, dst [4]byte, sport, dport uint16, flags byte) []byte {
	p := make([]byte, 40)
	p[0], p[9] = 0x45, 6
	binary.BigEndian.PutUint16(p[2:], 40)
	copy(p[12:], src[:])
	copy(p[16:], dst[:])
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	p[32] = 5 << 4
	p[33] = flags
	return p
}

var (
	revDevice = [4]byte{10, 77, 0, 2}
	revServer = [4]byte{198, 51, 100, 7}
)

// floodTunnel returns n copies of packet, then blocks until its context ends.
type floodTunnel struct {
	packet []byte
	left   atomic.Int64
}

func (f *floodTunnel) WritePacket([]byte) error { return nil }
func (f *floodTunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	if f.left.Add(-1) >= 0 {
		return append([]byte(nil), f.packet...), nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}
func (f *floodTunnel) TryReadPacket() []byte { return nil }
func (f *floodTunnel) Close() error          { return nil }

// R3 P0: draining many packets from the old backend does not grow the goroutine count (the pump's context is made
// once, not per packet).
func TestDrainPumpGoroutinesFlat(t *testing.T) {
	const packets = 10000
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	flood := &floodTunnel{packet: tcpPacket(revServer, revDevice, 443, 40000, pfACK)}
	flood.left.Store(packets)
	old := &session{ctx: ctx, tunnel: flood}
	var table flowTable
	table.note(protoFlow{}, 0) // nothing relevant: the flow is adopted on its first inbound packet
	d := newDrain(old, &table, time.Now())
	e := NewEngine()
	before := runtime.NumGoroutine()
	go e.pumpDrain(d)
	for range packets {
		select {
		case <-d.in:
		case <-time.After(5 * time.Second):
			t.Fatal("the pump stalled")
		}
	}
	if grown := runtime.NumGoroutine() - before; grown > 2 {
		t.Fatalf("%d goroutines more after draining %d packets (want flat)", grown, packets)
	}
	e.endDrainOf(d)
}

// steadyTunnel always has a packet.
type steadyTunnel struct{ packet []byte }

func (s steadyTunnel) WritePacket([]byte) error                   { return nil }
func (s steadyTunnel) ReadPacket(context.Context) ([]byte, error) { return s.packet, nil }
func (s steadyTunnel) TryReadPacket() []byte                      { return nil }
func (s steadyTunnel) Close() error                               { return nil }

// R3 P2a: with both protocols registered and no switch in progress, a read allocates nothing.
func TestReadLiveSteadyStateNoAlloc(t *testing.T) {
	e := NewEngine()
	e.protocols.tracking.Store(true)
	live := &session{ctx: t.Context(), tunnel: steadyTunnel{tcpPacket(revServer, revDevice, 443, 40000, pfACK)}}
	e.live = live
	_, _ = e.readLive(live) // the read context, made once
	if n := testing.AllocsPerRun(1000, func() {
		if _, err := e.readLive(live); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("%v allocations per read in steady state", n)
	}
}

// R3 P2c: a full flow table makes room in O(1), dropping its oldest flow.
func TestFlowTableEvictsOldest(t *testing.T) {
	var table flowTable
	key := func(i int) protoFlow { return protoFlow{proto: 17, sport: uint16(i), dport: uint16(i >> 16)} }
	for i := range maxSeenFlows + 10 {
		table.note(key(i), 100)
	}
	if n := len(table.seen); n != maxSeenFlows {
		t.Fatalf("%d flows kept, want %d", n, maxSeenFlows)
	}
	if _, ok := table.seen[key(0)]; ok {
		t.Fatal("the oldest flow was kept")
	}
	if _, ok := table.seen[key(maxSeenFlows+9)]; !ok {
		t.Fatal("the newest flow was not kept")
	}
}

// R2: a packet from the old backend on a flow the new backend owns is dropped; one on the old backend's flow, or on
// a connection it carried from before the switch, reaches the device.
func TestDrainInboundOwnership(t *testing.T) {
	d := newDrain(&session{ctx: t.Context()}, &flowTable{}, time.Now())
	now := time.Now().UnixNano()
	// A new connection after the switch: the new backend's.
	if d.owns(tcpPacket(revDevice, revServer, 40001, 443, pfSYN), now) {
		t.Fatal("a new connection's SYN went to the old backend")
	}
	if d.inbound(tcpPacket(revServer, revDevice, 443, 40001, pfSYN|pfACK), now) {
		t.Fatal("the old backend's packet on the new backend's flow reached the device")
	}
	// A connection from before the switch (its server sends first).
	if !d.inbound(tcpPacket(revServer, revDevice, 443, 40002, pfACK), now) {
		t.Fatal("the old backend's own connection was dropped")
	}
	if !d.owns(tcpPacket(revDevice, revServer, 40002, 443, pfACK), now) {
		t.Fatal("the device's answer on the old connection did not go to the old backend")
	}
}

// R2: a switch keeps the run's strictest flags: 阻止局域网 and 高安全模式 from the start hold after a switch to a
// protocol registered without them, both ways; 高安全模式 also drops a Rome ticket import.
func TestSwitchKeepsStrictFlags(t *testing.T) {
	fastDrain(t)
	sol := &solomonStandIn{}
	sol.install(t)
	relayLink, relay := strictRelay(t)
	_ = relay

	// Solomon with both flags, then Rome registered without them.
	e := NewEngine()
	if err := e.StartWireGuard("192.0.2.1:51820", "k", "k", "", "k", 1280, true, true, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.SetRomeLink(relayLink, false); err != nil {
		t.Fatal(err)
	}
	e.SetRomeTickets([]byte("keychain"))
	if e.rome.pending != nil {
		t.Fatal("高安全模式 kept a Rome ticket import")
	}
	if err := e.SwitchProtocol(ProtocolRome); err != nil {
		t.Fatal(err)
	}
	if p := e.current().policy; !p.blockPlainDNS {
		t.Fatal("高安全模式 was lost in the switch to Rome")
	}
	if e.rome.store != nil {
		t.Fatal("the Rome session keeps tickets in 高安全模式")
	}
	e.Stop()

	// Rome with both flags, then Solomon registered without them.
	e = NewEngine()
	defer e.Stop()
	if err := e.StartRome(relayLink, 1280, true, true); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSolomonParams("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.SwitchProtocol(ProtocolSolomon); err != nil {
		t.Fatal(err)
	}
	if p := e.current().policy; !p.blockLAN || !p.blockPlainDNS || !p.filterInbound {
		t.Fatalf("flags lost in the switch to Solomon: %+v", p)
	}
}

func strictRelay(t *testing.T) (string, *rometest.Relay) {
	t.Helper()
	relay := rometest.Start(t, rometest.Options{})
	return mustEncode(t, relay.NewUser(t, "")), relay
}
