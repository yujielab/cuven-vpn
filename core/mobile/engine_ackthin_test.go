package mobile

import (
	"encoding/binary"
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
