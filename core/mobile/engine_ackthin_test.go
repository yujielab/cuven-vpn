package mobile

import (
	"context"
	"encoding/binary"
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/ackthin"
)

// slotACK is a pure TCP ACK from the device with acknowledgment number ack.
func slotACK(ack uint32) []byte {
	segment := testTCP(50000, 443, tcpACK)
	binary.BigEndian.PutUint32(segment[8:12], ack)
	binary.BigEndian.PutUint16(segment[14:16], 512)
	return testIPv4(slotLocal, slotRemote, protocolTCP, segment)
}

// TestACKThinningSlot fills D14-P7's slot: of three pure ACKs of one flow in a batch only the last reaches the
// tunnel, and other packets pass; WriteBatch still does not allocate.
func TestACKThinningSlot(t *testing.T) {
	engine, tun := startSlotEngine(t, packetPolicy{blockPlainDNS: true, filterInbound: true}, &slotLog{})
	engine.current().ackthin = &ackthin.Thinner{}
	if err := engine.WriteBatch(encodeTestBatch(slotACK(1000), slotOut(1001), slotACK(2000), slotACK(3000))); err != nil {
		t.Fatal(err)
	}
	tun.mu.Lock()
	sent := len(tun.outbound)
	last := tun.outbound[len(tun.outbound)-1]
	tun.mu.Unlock()
	if sent != 2 || binary.BigEndian.Uint32(last[28:32]) != 3000 {
		t.Fatalf("sent %d packets, last ack %d; want the UDP packet and ack 3000", sent, binary.BigEndian.Uint32(last[28:32]))
	}

	batch := encodeTestBatch(slotACK(1000), slotOut(5001), slotACK(2000))
	engine.current().tunnel = &discardTunnel{}
	if allocs := testing.AllocsPerRun(100, func() { _ = engine.WriteBatch(batch) }); allocs != 0 {
		t.Fatalf("%v allocations per WriteBatch with ACK thinning", allocs)
	}
}

// TestACKThinningOffByDefault: until its device gate runs, no session thins.
func TestACKThinningOffByDefault(t *testing.T) {
	engine, _ := startSlotEngine(t, packetPolicy{}, &slotLog{})
	if engine.current().ackthin != nil {
		t.Fatal("a session thins ACKs by default")
	}
}

// TestACKThinningSwitch: with the switch on, a session on a WireGuard carrier thins ACKs and a Cuven Rome session does not.
func TestACKThinningSwitch(t *testing.T) {
	ackThinning.Store(true)
	t.Cleanup(func() { ackThinning.Store(false) })
	for carrier, want := range map[string]bool{carrierUDP: true, carrierHTTPS3: true, carrierRome: false} {
		engine, tun := NewEngine(), &loggingTunnel{queueTunnel: newQueueTunnel(), log: &slotLog{}}
		open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
		if err := engine.startCarrier(carrier, 1280, packetPolicy{}, nil, open); err != nil {
			t.Fatal(err)
		}
		if got := engine.current().ackthin != nil; got != want {
			t.Errorf("%s: thinning %v, want %v", carrier, got, want)
		}
		engine.Stop()
	}
}
