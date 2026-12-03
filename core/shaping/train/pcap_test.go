package train

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// capture builds a classic libpcap file.
type capture struct {
	buf   bytes.Buffer
	order binary.ByteOrder
}

func newCapture(order binary.ByteOrder, nanos bool, link uint32) *capture {
	c := &capture{order: order}
	magic := uint32(0xa1b2c3d4)
	if nanos {
		magic = 0xa1b23c4d
	}
	header := make([]byte, pcapHeaderSize)
	order.PutUint32(header[0:4], magic)
	order.PutUint16(header[4:6], 2)
	order.PutUint16(header[6:8], 4)
	order.PutUint32(header[16:20], 65535)
	order.PutUint32(header[20:24], link)
	c.buf.Write(header)
	return c
}

// add appends a record holding the first captured bytes of frame.
func (c *capture) add(seconds, fraction uint32, frame []byte, captured int) {
	record := make([]byte, pcapRecordSize)
	c.order.PutUint32(record[0:4], seconds)
	c.order.PutUint32(record[4:8], fraction)
	c.order.PutUint32(record[8:12], uint32(captured))
	c.order.PutUint32(record[12:16], uint32(len(frame)))
	c.buf.Write(record)
	c.buf.Write(frame[:captured])
}

func (c *capture) bytes() []byte { return c.buf.Bytes() }

func udpSegment(src, dst uint16, payload int) []byte {
	segment := make([]byte, 8+payload)
	binary.BigEndian.PutUint16(segment[0:2], src)
	binary.BigEndian.PutUint16(segment[2:4], dst)
	binary.BigEndian.PutUint16(segment[4:6], uint16(8+payload))
	return segment
}

// ipv4 wraps a transport segment; fragment is the flags and offset field.
func ipv4(protocol byte, fragment uint16, segment []byte) []byte {
	packet := make([]byte, 20, 20+len(segment))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(20+len(segment)))
	binary.BigEndian.PutUint16(packet[6:8], fragment)
	packet[8] = 64
	packet[9] = protocol
	return append(packet, segment...)
}

// ipv6 wraps a segment behind the given extension headers (each a
// next-header value and its 8-byte-aligned body).
func ipv6(next byte, extensions [][]byte, segment []byte) []byte {
	var body []byte
	for _, extension := range extensions {
		body = append(body, extension...)
	}
	body = append(body, segment...)
	packet := make([]byte, 40, 40+len(body))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(body)))
	packet[6] = next
	packet[7] = 64
	return append(packet, body...)
}

func ethernet(etherType uint16, vlans int, packet []byte) []byte {
	frame := make([]byte, 12)
	for range vlans {
		frame = binary.BigEndian.AppendUint16(frame, 0x8100)
		frame = binary.BigEndian.AppendUint16(frame, 7)
	}
	frame = binary.BigEndian.AppendUint16(frame, etherType)
	return append(frame, packet...)
}

func (c *capture) addFull(seconds, fraction uint32, frame []byte) {
	c.add(seconds, fraction, frame, len(frame))
}

func TestReadPCAPEthernet(t *testing.T) {
	c := newCapture(binary.LittleEndian, false, linkEthernet)
	c.addFull(100, 500, ethernet(0x0800, 0, ipv4(17, 0, udpSegment(50000, 443, 100))))
	c.addFull(100, 1500, ethernet(0x0800, 1, ipv4(17, 0x4000, udpSegment(443, 50000, 1200))))
	c.addFull(100, 1000, ethernet(0x0800, 0, ipv4(17, 0, udpSegment(50000, 444, 10)))) // Other port.
	c.addFull(100, 2000, ethernet(0x0800, 0, ipv4(6, 0, udpSegment(50000, 443, 10))))  // TCP.
	c.addFull(100, 3000, ethernet(0x0806, 0, make([]byte, 28)))                        // ARP.
	// The first fragment of a large datagram: the UDP header gives the size.
	c.addFull(100, 4000, ethernet(0x0800, 0, ipv4(17, 0x2000, udpSegment(50000, 443, 3000))[:500]))
	c.addFull(100, 5000, ethernet(0x0800, 0, ipv4(17, 0x0010, udpSegment(50000, 443, 64)))) // Later fragment.
	// A short snapshot still reports the UDP length.
	full := ethernet(0x86dd, 2, ipv6(0, [][]byte{{60, 0, 0, 0, 0, 0, 0, 0}, {17, 0, 0, 0, 0, 0, 0, 0}},
		udpSegment(443, 50000, 1400)))
	c.add(101, 0, full, 22+40+16+8)
	// A UDP length beyond the IP packet is malformed.
	bad := ipv4(17, 0, udpSegment(50000, 443, 100))
	binary.BigEndian.PutUint16(bad[24:26], 2000)
	c.addFull(101, 100, ethernet(0x0800, 0, bad))

	trace, stats, err := ReadPCAP(bytes.NewReader(c.bytes()), 443)
	if err != nil {
		t.Fatal(err)
	}
	want := Trace{
		{Time: 0, Dir: Up, Size: 100, Kind: 1},
		{Time: time.Millisecond, Dir: Down, Size: 1200, Kind: 1},
		{Time: 3500 * time.Microsecond, Dir: Up, Size: 3000, Kind: 1},
		{Time: 999500 * time.Microsecond, Dir: Down, Size: 1400, Kind: 1},
	}
	if len(trace) != len(want) {
		t.Fatalf("trace = %+v", trace)
	}
	for i := range want {
		if trace[i] != want[i] {
			t.Fatalf("packet %d = %+v, want %+v", i, trace[i], want[i])
		}
	}
	if stats.Records != 9 || stats.UDP != 5 || stats.Matched != 4 || stats.Malformed != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestReadPCAPLinkTypesAndByteOrders(t *testing.T) {
	ip4 := ipv4(17, 0, udpSegment(443, 1234, 77))
	ip6 := ipv6(17, nil, udpSegment(1234, 443, 88))
	sll := func(protocol uint16, packet []byte) []byte {
		frame := make([]byte, 16)
		binary.BigEndian.PutUint16(frame[14:16], protocol)
		return append(frame, packet...)
	}
	sll2 := func(protocol uint16, packet []byte) []byte {
		frame := make([]byte, 20)
		binary.BigEndian.PutUint16(frame[0:2], protocol)
		return append(frame, packet...)
	}
	null := func(packet []byte) []byte { return append([]byte{2, 0, 0, 0}, packet...) }
	for _, test := range []struct {
		name  string
		link  uint32
		v4    []byte
		v6    []byte
		order binary.ByteOrder
		nanos bool
	}{
		{"raw", linkRaw, ip4, ip6, binary.LittleEndian, false},
		{"raw-bsd", linkRawBSD, ip4, ip6, binary.BigEndian, true},
		{"ipv4/ipv6", linkIPv4, ip4, ip6, binary.BigEndian, false},
		{"null", linkNull, null(ip4), null(ip6), binary.LittleEndian, true},
		{"loop", linkLoop, null(ip4), null(ip6), binary.BigEndian, false},
		{"sll", linkSLL, sll(0x0800, ip4), sll(0x86dd, ip6), binary.LittleEndian, false},
		{"sll2", linkSLL2, sll2(0x0800, ip4), sll2(0x86dd, ip6), binary.LittleEndian, true},
	} {
		c := newCapture(test.order, test.nanos, test.link)
		fraction := uint32(250)
		if test.nanos {
			fraction = 250_000
		}
		c.addFull(7, 0, test.v4)
		c.addFull(7, fraction, test.v6)
		trace, _, err := ReadPCAP(bytes.NewReader(c.bytes()), 443)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if len(trace) != 2 || trace[0].Dir != Down || trace[0].Size != 77 || trace[1].Dir != Up ||
			trace[1].Size != 88 || trace[1].Time != 250*time.Microsecond {
			t.Fatalf("%s: trace = %+v", test.name, trace)
		}
	}
}

func TestReadPCAPErrors(t *testing.T) {
	valid := newCapture(binary.LittleEndian, false, linkRaw)
	valid.addFull(1, 0, ipv4(17, 0, udpSegment(1, 443, 10)))
	header := valid.bytes()[:pcapHeaderSize]
	withHeader := func(edit func([]byte)) []byte {
		h := append([]byte(nil), header...)
		edit(h)
		return h
	}
	oversized := append(append([]byte(nil), header...), make([]byte, pcapRecordSize)...)
	binary.LittleEndian.PutUint32(oversized[pcapHeaderSize+8:], maxPCAPRecord+1)
	other := newCapture(binary.LittleEndian, false, linkRaw)
	other.addFull(1, 0, ipv4(17, 0, udpSegment(1, 80, 10)))
	for name, test := range map[string]struct {
		data []byte
		port uint16
		want string
	}{
		"empty":        {nil, 443, "header"},
		"magic":        {withHeader(func(h []byte) { h[0] = 0 }), 443, "not a libpcap"},
		"pcapng":       {withHeader(func(h []byte) { copy(h, []byte{0x0a, 0x0d, 0x0d, 0x0a}) }), 443, "pcapng"},
		"version":      {withHeader(func(h []byte) { h[4] = 1 }), 443, "version"},
		"link":         {withHeader(func(h []byte) { h[20] = 105 }), 443, "link type"},
		"port":         {valid.bytes(), 0, "port"},
		"short record": {append(append([]byte(nil), header...), 1, 2, 3), 443, "truncated record header"},
		"short data":   {valid.bytes()[:len(valid.bytes())-1], 443, "truncated record"},
		"oversized":    {oversized, 443, "exceeds"},
		"no packets":   {other.bytes(), 443, "no UDP"},
	} {
		_, _, err := ReadPCAP(bytes.NewReader(test.data), test.port)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %v, want %q", name, err, test.want)
		}
	}
}

func FuzzReadPCAP(f *testing.F) {
	c := newCapture(binary.LittleEndian, false, linkEthernet)
	c.addFull(1, 0, ethernet(0x0800, 1, ipv4(17, 0, udpSegment(5, 443, 30))))
	c.addFull(1, 10, ethernet(0x86dd, 0, ipv6(44, [][]byte{{17, 0, 0, 1, 0, 0, 0, 0}}, udpSegment(443, 5, 40))))
	f.Add(c.bytes())
	raw := newCapture(binary.BigEndian, true, linkRaw)
	raw.addFull(3, 7, ipv6(0, [][]byte{{51, 0, 0, 0, 0, 0, 0, 0}, {17, 0, 0, 0, 0, 0, 0, 0}}, udpSegment(5, 443, 9)))
	f.Add(raw.bytes())
	sll := newCapture(binary.LittleEndian, false, linkSLL2)
	sll.addFull(1, 0, append(make([]byte, 20), ipv4(17, 0x2000, udpSegment(443, 5, 2000))[:100]...))
	f.Add(sll.bytes())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		trace, stats, err := ReadPCAP(bytes.NewReader(data), 443)
		if stats.Matched > stats.UDP || stats.UDP > stats.Records || stats.Malformed > stats.Records {
			t.Fatalf("inconsistent stats %+v", stats)
		}
		if err != nil {
			return
		}
		if len(trace) != stats.Matched || len(trace) == 0 {
			t.Fatalf("%d packets, stats %+v", len(trace), stats)
		}
		for i, p := range trace {
			if p.Size < 0 || p.Size > 65535-8 || p.Dir > Down || p.Time < 0 || (i > 0 && p.Time < trace[i-1].Time) {
				t.Fatalf("invalid packet %d: %+v", i, p)
			}
		}
	})
}
