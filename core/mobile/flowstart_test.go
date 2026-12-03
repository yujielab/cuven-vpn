package mobile

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// coverObserver records reported flow starts.
type coverObserver struct {
	mu   sync.Mutex
	rtts []time.Duration
}

func (o *coverObserver) FlowStarted(innerRTT time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rtts = append(o.rtts, innerRTT)
}

func (o *coverObserver) reported() []time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]time.Duration(nil), o.rtts...)
}

// coverPacket builds an IPv4 or IPv6 packet around transport.
func coverPacket(src, dst string, protocol uint8, transport []byte) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if s.Is4() {
		packet := make([]byte, 20+len(transport))
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		packet[8] = 64
		packet[9] = protocol
		copy(packet[12:16], s.AsSlice())
		copy(packet[16:20], d.AsSlice())
		copy(packet[20:], transport)
		return packet
	}
	packet := make([]byte, 40+len(transport))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(transport)))
	packet[6] = protocol
	packet[7] = 64
	copy(packet[8:24], s.AsSlice())
	copy(packet[24:40], d.AsSlice())
	copy(packet[40:], transport)
	return packet
}

func coverTCP(sport, dport uint16, flags byte) []byte {
	segment := make([]byte, 20)
	binary.BigEndian.PutUint16(segment[0:2], sport)
	binary.BigEndian.PutUint16(segment[2:4], dport)
	segment[12] = 0x50
	segment[13] = flags
	return segment
}

func coverUDP(sport, dport uint16, payload []byte) []byte {
	datagram := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(datagram[0:2], sport)
	binary.BigEndian.PutUint16(datagram[2:4], dport)
	binary.BigEndian.PutUint16(datagram[4:6], uint16(len(datagram)))
	copy(datagram[8:], payload)
	return datagram
}

const (
	coverSYN = 0x02
	coverACK = 0x10
)

func coverDetector(level cover.Level, measureRTT bool) (*flowDetector, *coverObserver, *time.Time) {
	observer := &coverObserver{}
	d := newFlowDetector(level, measureRTT, observer)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	return d, observer, &now
}

func TestFlowDetectorOffOrWithoutObserver(t *testing.T) {
	if newFlowDetector(cover.Off, true, &coverObserver{}) != nil {
		t.Fatal("level 0 has a detector")
	}
	if newFlowDetector(cover.Strong, true, nil) != nil {
		t.Fatal("detector without an observer")
	}
	var d *flowDetector
	d.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(50000, 443, coverSYN))})
	d.inbound(coverPacket("192.0.2.1", "10.0.0.2", flowTCP, coverTCP(443, 50000, coverSYN|coverACK)))
}

func TestFlowDetectorSYN(t *testing.T) {
	d, observer, now := coverDetector(cover.Balanced, false)
	syn := coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(50000, 443, coverSYN))
	d.outbound([][]byte{
		syn,
		coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(50001, 443, coverACK)),          // Not a start.
		coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(50002, 443, coverSYN|coverACK)), // A server's answer.
	})
	if got := observer.reported(); len(got) != 1 || got[0] != 0 {
		t.Fatalf("reported %v, want one start without RTT", got)
	}
	// Retransmissions within 3 s are suppressed; afterwards it counts again.
	*now = now.Add(2 * time.Second)
	d.outbound([][]byte{syn})
	if len(observer.reported()) != 1 {
		t.Fatal("retransmitted SYN reported")
	}
	*now = now.Add(2 * time.Second)
	d.outbound([][]byte{syn})
	if len(observer.reported()) != 2 {
		t.Fatal("SYN after the suppression window not reported")
	}
	// Without measureRTT the SYN-ACK is not inspected.
	d.inbound(coverPacket("192.0.2.1", "10.0.0.2", flowTCP, coverTCP(443, 50000, coverSYN|coverACK)))
	if len(observer.reported()) != 2 {
		t.Fatal("SYN-ACK reported without measureRTT")
	}
}

func TestFlowDetectorSYNACKRTT(t *testing.T) {
	d, observer, now := coverDetector(cover.Strong, true)
	d.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(50000, 443, coverSYN))})
	if len(observer.reported()) != 0 {
		t.Fatal("SYN reported before its SYN-ACK")
	}
	*now = now.Add(37 * time.Millisecond)
	// A SYN-ACK of another flow does not match.
	d.inbound(coverPacket("192.0.2.1", "10.0.0.2", flowTCP, coverTCP(443, 50001, coverSYN|coverACK)))
	d.inbound(coverPacket("192.0.2.9", "10.0.0.2", flowTCP, coverTCP(443, 50000, coverSYN|coverACK)))
	if len(observer.reported()) != 0 {
		t.Fatal("unrelated SYN-ACK matched")
	}
	synack := coverPacket("192.0.2.1", "10.0.0.2", flowTCP, coverTCP(443, 50000, coverSYN|coverACK))
	d.inbound(synack)
	if got := observer.reported(); len(got) != 1 || got[0] != 37*time.Millisecond {
		t.Fatalf("reported %v, want 37ms", got)
	}
	// A duplicate SYN-ACK is reported once.
	d.inbound(synack)
	if len(observer.reported()) != 1 {
		t.Fatal("duplicate SYN-ACK reported")
	}
}

func TestFlowDetectorQUICInitial(t *testing.T) {
	d, observer, now := coverDetector(cover.Strong, true)
	initial := make([]byte, 1200)
	initial[0] = 0xc3
	d.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowUDP, coverUDP(50000, 443, initial))})
	if got := observer.reported(); len(got) != 1 || got[0] != 0 {
		t.Fatalf("QUIC Initial reported %v", got)
	}
	// The connection's other Initials are suppressed.
	*now = now.Add(100 * time.Millisecond)
	d.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowUDP, coverUDP(50000, 443, initial))})
	short := make([]byte, 1200)
	short[0] = 0x43 // Short header.
	small := make([]byte, 1199)
	small[0] = 0xc3
	d.outbound([][]byte{
		coverPacket("10.0.0.2", "192.0.2.1", flowUDP, coverUDP(50001, 443, short)),
		coverPacket("10.0.0.2", "192.0.2.1", flowUDP, coverUDP(50002, 443, small)),
		coverPacket("10.0.0.2", "192.0.2.1", flowUDP, coverUDP(50003, 8443, initial)),
	})
	if len(observer.reported()) != 1 {
		t.Fatalf("reported %v", observer.reported())
	}
}

func TestFlowDetectorIPv6AndRing(t *testing.T) {
	d, observer, now := coverDetector(cover.Strong, true)
	d.outbound([][]byte{coverPacket("2001:db8::2", "2001:db8::1", flowTCP, coverTCP(50000, 443, coverSYN))})
	*now = now.Add(12 * time.Millisecond)
	d.inbound(coverPacket("2001:db8::1", "2001:db8::2", flowTCP, coverTCP(443, 50000, coverSYN|coverACK)))
	if got := observer.reported(); len(got) != 1 || got[0] != 12*time.Millisecond {
		t.Fatalf("IPv6 reported %v", got)
	}
	// The ring holds 64 starts: the 65th new flow evicts the oldest.
	b, bObserver, _ := coverDetector(cover.Balanced, false)
	for port := range uint16(65) {
		b.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(40000+port, 443, coverSYN))})
	}
	b.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(40000, 443, coverSYN))})
	b.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(40064, 443, coverSYN))})
	if n := len(bObserver.reported()); n != 66 {
		t.Fatalf("%d starts reported, want 66 (evicted flow again, recent one suppressed)", n)
	}
}

// The detector keeps keyed hashes and times only, never an address or port.
func TestFlowDetectorRetainsNoAddress(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[flowDetector](), reflect.TypeFor[flowStart]()} {
		for field := range typ.Fields() {
			switch field.Type.Kind() {
			case reflect.Array:
				if field.Type.Len() != 0 && field.Type.Elem() != reflect.TypeFor[flowStart]() {
					t.Fatalf("%s.%s is an array of %v", typ.Name(), field.Name, field.Type.Elem())
				}
			case reflect.Slice, reflect.String:
				t.Fatalf("%s.%s can hold bytes", typ.Name(), field.Name)
			}
		}
	}
	d, _, _ := coverDetector(cover.Strong, true)
	d.outbound([][]byte{coverPacket("10.0.0.2", "192.0.2.1", flowTCP, coverTCP(50000, 443, coverSYN))})
	for _, e := range d.ring {
		if e.occupied && (e.hash == 0 || uint32(e.hash) == binary.BigEndian.Uint32([]byte{192, 0, 2, 1})) {
			t.Fatal("ring entry is not a keyed hash")
		}
	}
}
