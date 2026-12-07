package mobile

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
	"time"
)

// bypassTestPacket builds an IPv4/UDP packet with a valid header length field (checksums are not checked here).
func bypassTestPacket(src, dst netip.AddrPort, payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(packet[12:16], s[:])
	copy(packet[16:20], d[:])
	binary.BigEndian.PutUint16(packet[20:22], src.Port())
	binary.BigEndian.PutUint16(packet[22:24], dst.Port())
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}

// dnsQueryMessage is a minimal A query for name.
func dnsQueryMessage(name string) []byte {
	message := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range splitLabels(name) {
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	return append(message, 0, 0, 1, 0, 1)
}

func splitLabels(name string) []string {
	var labels []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			labels = append(labels, name[start:i])
			start = i + 1
		}
	}
	return labels
}

func TestBypassForwardsDNSThroughStrictEngine(t *testing.T) {
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"ipv6":false,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	if err := bypass.SetRules(`{"v":1,"enabled":true,"revision":3,"rules":[{"domain":"exempt-test.com","exact":false}]}`); err != nil || bypass.RuleCount() != 1 {
		t.Fatalf("SetRules = %d, %v", bypass.RuleCount(), err)
	}

	engine, sink := NewEngine(), newQueueTunnel()
	defer engine.Stop()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
	if err := engine.start(1280, packetPolicy{blockPlainDNS: true}, open); err != nil {
		t.Fatal(err)
	}
	bypass.Attach(engine)

	client := netip.MustParseAddrPort("172.16.0.2:53001")
	resolver := netip.MustParseAddrPort("198.19.255.9:53")
	query := bypassTestPacket(client, resolver, dnsQueryMessage("other-site.com"))
	ownDNS := bypassTestPacket(netip.MustParseAddrPort("172.16.0.2:53002"), netip.MustParseAddrPort("1.1.1.1:53"), dnsQueryMessage("other-site.com"))
	if err := bypass.WriteBatch(encodeTestBatch(query, ownDNS)); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	outbound := sink.outbound
	sink.mu.Unlock()
	if len(outbound) != 1 {
		t.Fatalf("engine sent %d packets, want only the forwarded query (the app's own plain DNS stays blocked)", len(outbound))
	}
	if netip.AddrFrom4([4]byte(outbound[0][16:20])) != netip.MustParseAddr("1.1.1.1") {
		t.Fatal("query not forwarded to the upstream server")
	}

	// The upstream reply comes back through the engine, rewritten to come from the resolver.
	reply := append([]byte(nil), outbound[0]...)
	copy(reply[12:16], outbound[0][16:20])
	copy(reply[16:20], outbound[0][12:16])
	binary.BigEndian.PutUint16(reply[20:22], 53)
	binary.BigEndian.PutUint16(reply[22:24], client.Port())
	reply[28+2] |= 0x80 // QR
	sink.inbound <- reply
	batch, err := engine.ReadBatch()
	if err != nil {
		t.Fatal(err)
	}
	delivered := decodeTestBatch(t, batch)
	if len(delivered) != 1 || netip.AddrFrom4([4]byte(delivered[0][12:16])) != resolver.Addr() {
		t.Fatalf("reply not rewritten to the resolver: %x", delivered)
	}

	// Detached: non-exempt traffic is blocked, exempt names are still answered.
	bypass.Detach()
	if engine.inbound.Load() != nil {
		t.Fatal("detached engine keeps the rewrite hook")
	}
	if err := bypass.WriteBatch(encodeTestBatch(bypassTestPacket(client, resolver, dnsQueryMessage("other-site.com")))); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	sent := len(sink.outbound)
	sink.mu.Unlock()
	if sent != 1 {
		t.Fatal("a query left while no engine was attached")
	}
}

func TestBypassSettingsAndClose(t *testing.T) {
	bypass2, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass2.Close()
	// Rules switched off clear the set.
	if err := bypass2.SetRules(`{"v":1,"enabled":false,"revision":4,"rules":[{"domain":"exempt-test.com"}]}`); err != nil || bypass2.RuleCount() != 0 {
		t.Fatalf("disabled settings kept %d rules (%v)", bypass2.RuleCount(), err)
	}
	if err := bypass2.SetRules(`{"v":2}`); err == nil {
		t.Fatal("unknown version accepted")
	}
	if bypass2.HasRules() || bypass2.Revision() != 4 {
		t.Fatal("state after invalid settings changed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = bypass2.ReadBatch()
	}()
	bypass2.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ReadBatch did not return after Close")
	}
}

func TestNewBypassRejectsBadConfig(t *testing.T) {
	for _, config := range []string{
		`{}`,
		`{"resolver":"10.0.0.1","mtu":1280}`,
		`{"resolver":"198.19.255.9","mtu":100}`,
		`not json`,
	} {
		if _, err := NewBypass(config); err == nil {
			t.Errorf("NewBypass(%s) succeeded", config)
		}
	}
}

// ReadBatch frames only packets the extension accepts: none empty, none longer than the MTU (the extension's
// reader used to stop for the rest of the session on such a batch).
func TestBypassFramesOnlyAcceptablePackets(t *testing.T) {
	b := &Bypass{mtu: 1280}
	batch := b.appendFramed(nil, nil)
	batch = b.appendFramed(batch, make([]byte, 1281))
	if len(batch) != 0 {
		t.Fatalf("framed an empty or oversize packet: %d bytes", len(batch))
	}
	good := make([]byte, 1280)
	good[0] = 0x45
	batch = b.appendFramed(batch, good)
	if len(batch) != 2+1280 || batch[0] != 0x05 || batch[1] != 0x00 {
		t.Fatalf("batch = %d bytes, header %x", len(batch), batch[:2])
	}
}

// queuedPackets is a packetSource over a fixed queue; ReadPacket fails once it is empty (a closed layer).
type queuedPackets struct{ queue [][]byte }

func (q *queuedPackets) ReadPacket(context.Context) ([]byte, error) {
	if len(q.queue) == 0 {
		return nil, errBypassClosed
	}
	p := q.queue[0]
	q.queue = q.queue[1:]
	return p, nil
}

func (q *queuedPackets) TryReadPacket() []byte {
	if len(q.queue) == 0 {
		return nil
	}
	p := q.queue[0]
	q.queue = q.queue[1:]
	return p
}

// ReadBatch's loops: a dropped first packet waits for the next, dropped packets do not count towards the 64, and
// a closed layer is an error, never an empty batch.
func TestBypassReadBatchDropsAndCounts(t *testing.T) {
	good := make([]byte, 40)
	good[0] = 0x45
	queue := [][]byte{nil, make([]byte, 1281)}
	for i := 0; i < 70; i++ {
		queue = append(queue, good)
		if i%10 == 0 {
			queue = append(queue, []byte{})
		}
	}
	source := &queuedPackets{queue: queue}
	b := &Bypass{mtu: 1280, out: source}
	batch, err := b.ReadBatch()
	if err != nil {
		t.Fatal(err)
	}
	if want := maxBatchPackets * (2 + len(good)); len(batch) != want {
		t.Fatalf("first batch = %d bytes, want %d (64 good packets)", len(batch), want)
	}
	batch, err = b.ReadBatch()
	if err != nil || len(batch) != 6*(2+len(good)) {
		t.Fatalf("second batch = %d bytes, %v", len(batch), err)
	}
	if batch, err = b.ReadBatch(); err == nil || batch != nil {
		t.Fatalf("closed: %d bytes, %v", len(batch), err)
	}
	// Only bad packets, then closed: an error, not an empty batch.
	b.out = &queuedPackets{queue: [][]byte{{}, make([]byte, 2000)}}
	if batch, err = b.ReadBatch(); err == nil || batch != nil {
		t.Fatalf("bad then closed: %d bytes, %v", len(batch), err)
	}
}
