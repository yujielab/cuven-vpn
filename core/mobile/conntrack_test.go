package mobile

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func testIPv4(src, dst string, protocol byte, transport []byte) []byte {
	packet := make([]byte, ipv4HeaderSize, ipv4HeaderSize+len(transport))
	packet[0], packet[8], packet[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(packet[2:4], uint16(ipv4HeaderSize+len(transport)))
	source, destination := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(packet[12:16], source[:])
	copy(packet[16:20], destination[:])
	return append(packet, transport...)
}

func testIPv6(src, dst string, next byte, payload []byte) []byte {
	packet := make([]byte, ipv6HeaderSize, ipv6HeaderSize+len(payload))
	packet[0], packet[6], packet[7] = 0x60, next, 64
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	source, destination := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(packet[8:24], source[:])
	copy(packet[24:40], destination[:])
	return append(packet, payload...)
}

func testUDP(srcPort, dstPort uint16, payload []byte) []byte {
	header := make([]byte, udpHeaderSize, udpHeaderSize+len(payload))
	binary.BigEndian.PutUint16(header[0:2], srcPort)
	binary.BigEndian.PutUint16(header[2:4], dstPort)
	binary.BigEndian.PutUint16(header[4:6], uint16(udpHeaderSize+len(payload)))
	return append(header, payload...)
}

func testTCP(srcPort, dstPort uint16, flags byte) []byte {
	header := make([]byte, tcpHeaderSize)
	binary.BigEndian.PutUint16(header[0:2], srcPort)
	binary.BigEndian.PutUint16(header[2:4], dstPort)
	header[12], header[13] = 0x50, flags
	return header
}

// testICMP builds an ICMP or ICMPv6 message; rest is the second word
// (identifier and sequence, MTU, pointer or unused).
func testICMP(kind, code byte, rest uint32, body []byte) []byte {
	message := make([]byte, icmpHeaderSize, icmpHeaderSize+len(body))
	message[0], message[1] = kind, code
	binary.BigEndian.PutUint32(message[4:8], rest)
	return append(message, body...)
}

func testEcho(kind byte, id, sequence uint16) []byte {
	return testICMP(kind, 0, uint32(id)<<16|uint32(sequence), []byte("cuven-ping"))
}

const (
	tcpSYN = 0x02
	tcpACK = 0x10
)

// testFilter returns a filter with a clock the test controls.
func testFilter(limit int) (*inboundFilter, *time.Duration) {
	f := newInboundFilter(limit)
	now := new(time.Duration)
	f.clock = func() time.Duration { return *now }
	return f, now
}

// checkFilter verifies the table's internal links and bound.
func checkFilter(t *testing.T, f *inboundFilter) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.entries) > f.limit || len(f.index) > f.limit {
		t.Fatalf("table holds %d entries and %d flows, limit %d", len(f.entries), len(f.index), f.limit)
	}
	if len(f.entries) != len(f.index)+len(f.free) {
		t.Fatalf("%d entries, %d flows, %d free", len(f.entries), len(f.index), len(f.free))
	}
	linked := 0
	for class, list := range f.lists {
		previous := noEntry
		for index := list.head; index != noEntry; index = f.entries[index].next {
			entry := f.entries[index]
			if entry.prev != previous || entry.class != flowClass(class) || f.index[entry.key] != index {
				t.Fatalf("class %d entry %d is inconsistent: %+v", class, index, entry)
			}
			if previous != noEntry && f.entries[previous].seen < entry.seen {
				t.Fatalf("class %d is not ordered by activity", class)
			}
			previous = index
			linked++
		}
		if list.tail != previous {
			t.Fatalf("class %d tail is %d, want %d", class, list.tail, previous)
		}
	}
	if linked != len(f.index) {
		t.Fatalf("%d linked entries, %d flows", linked, len(f.index))
	}
}

func TestInboundFilterAdmitsReplies(t *testing.T) {
	hopByHop := func(next byte, transport []byte) []byte {
		return append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, transport...)
	}
	for _, test := range []struct {
		name            string
		outbound, reply []byte
		wrong           [][]byte
	}{
		{
			name:     "IPv4 UDP",
			outbound: testIPv4("198.18.0.7", "203.0.113.5", protocolUDP, testUDP(50000, 443, []byte("hello"))),
			reply:    testIPv4("203.0.113.5", "198.18.0.7", protocolUDP, testUDP(443, 50000, []byte("world"))),
			wrong: [][]byte{
				testIPv4("203.0.113.5", "198.18.0.7", protocolUDP, testUDP(443, 50001, nil)),    // other local port
				testIPv4("203.0.113.5", "198.18.0.7", protocolUDP, testUDP(444, 50000, nil)),    // other remote port
				testIPv4("203.0.113.6", "198.18.0.7", protocolUDP, testUDP(443, 50000, nil)),    // other remote host
				testIPv4("203.0.113.5", "198.18.0.8", protocolUDP, testUDP(443, 50000, nil)),    // other local address
				testIPv4("203.0.113.5", "198.18.0.7", protocolTCP, testTCP(443, 50000, tcpACK)), // other protocol
			},
		},
		{
			name:     "IPv4 TCP",
			outbound: testIPv4("198.18.0.7", "203.0.113.5", protocolTCP, testTCP(50000, 443, tcpSYN)),
			reply:    testIPv4("203.0.113.5", "198.18.0.7", protocolTCP, testTCP(443, 50000, tcpSYN|tcpACK)),
			wrong: [][]byte{
				testIPv4("203.0.113.5", "198.18.0.7", protocolTCP, testTCP(443, 50001, tcpSYN|tcpACK)),
				testIPv4("203.0.113.5", "198.18.0.7", protocolUDP, testUDP(443, 50000, nil)),
			},
		},
		{
			name:     "IPv6 UDP",
			outbound: testIPv6("fd12:3456:789a::2", "2001:db8::5", protocolUDP, testUDP(50000, 443, []byte("hello"))),
			reply:    testIPv6("2001:db8::5", "fd12:3456:789a::2", protocolUDP, testUDP(443, 50000, []byte("world"))),
			wrong: [][]byte{
				testIPv6("2001:db8::6", "fd12:3456:789a::2", protocolUDP, testUDP(443, 50000, nil)),
				// The same address bytes as IPv4 must not match an IPv6 flow.
				testIPv4("32.1.13.184", "253.18.52.86", protocolUDP, testUDP(443, 50000, nil)),
			},
		},
		{
			name:     "IPv6 TCP after extension header",
			outbound: testIPv6("fd12:3456:789a::2", "2001:db8::5", 0, hopByHop(protocolTCP, testTCP(50000, 443, tcpSYN))),
			reply:    testIPv6("2001:db8::5", "fd12:3456:789a::2", 0, hopByHop(protocolTCP, testTCP(443, 50000, tcpSYN|tcpACK))),
			wrong: [][]byte{
				testIPv6("2001:db8::5", "fd12:3456:789a::2", protocolTCP, testTCP(443, 50002, tcpACK)),
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _ := testFilter(maxTrackedFlows)
			if f.admit(test.reply) {
				t.Fatal("reply admitted before the device sent on the flow")
			}
			f.recordOutbound([][]byte{test.outbound})
			if !f.admit(test.reply) {
				t.Fatal("reply on an outbound flow was dropped")
			}
			for i, packet := range test.wrong {
				if f.admit(packet) {
					t.Fatalf("packet %d outside the flow was admitted", i)
				}
			}
			checkFilter(t, f)
		})
	}
}

func TestInboundFilterDropsUnsolicited(t *testing.T) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	const local6, remote6 = "fd12:3456:789a::2", "2001:db8::5"
	f, _ := testFilter(maxTrackedFlows)
	f.recordOutbound([][]byte{
		testIPv4(local, remote, protocolUDP, testUDP(50000, 443, nil)),
		testIPv6(local6, remote6, protocolUDP, testUDP(50000, 443, nil)),
		// Neither replies nor errors create flows.
		testIPv4(local, remote, protocolICMP, testEcho(0, 9, 1)),
		testIPv4(local, remote, protocolICMP, testICMP(3, 3, 0, make([]byte, 28))),
		testIPv4(local, remote, 47, make([]byte, 8)), // GRE
	})

	mf := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))
	mf[6] = 0x20 // More Fragments.
	offset := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))
	offset[7] = 1
	fragment6 := testIPv6(remote6, local6, 44, append([]byte{protocolUDP, 0, 0, 1, 0, 0, 0, 7}, testUDP(443, 50000, nil)...))
	badLength := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))
	binary.BigEndian.PutUint16(badLength[2:4], uint16(len(badLength)-1))
	padded := append(testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil)), 0)
	shortUDP := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil)[:6])
	badIHL := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))
	badIHL[0] = 0x44

	for name, packet := range map[string][]byte{
		"TCP SYN":                testIPv4(remote, local, protocolTCP, testTCP(443, 22, tcpSYN)),
		"UDP to unused port":     testIPv4(remote, local, protocolUDP, testUDP(443, 50001, nil)),
		"echo request":           testIPv4(remote, local, protocolICMP, testEcho(8, 9, 1)),
		"echo reply never asked": testIPv4(remote, local, protocolICMP, testEcho(0, 9, 1)),
		"redirect":               testIPv4(remote, local, protocolICMP, testICMP(5, 1, 0, testIPv4(local, remote, protocolUDP, testUDP(50000, 443, nil)))),
		"source quench":          testIPv4(remote, local, protocolICMP, testICMP(4, 0, 0, testIPv4(local, remote, protocolUDP, testUDP(50000, 443, nil)))),
		"timestamp":              testIPv4(remote, local, protocolICMP, testICMP(13, 0, 0, make([]byte, 12))),
		"GRE":                    testIPv4(remote, local, 47, make([]byte, 8)),
		"ICMPv6 echo request":    testIPv6(remote6, local6, protocolICMPv6, testEcho(128, 9, 1)),
		"router advertisement":   testIPv6("fe80::1", local6, protocolICMPv6, testICMP(134, 0, 0, make([]byte, 8))),
		"neighbor solicitation":  testIPv6("fe80::1", local6, protocolICMPv6, testICMP(135, 0, 0, make([]byte, 16))),
		"ICMPv4 in IPv6":         testIPv6(remote6, local6, protocolICMP, testEcho(0, 9, 1)),
		"ICMPv6 in IPv4":         testIPv4(remote, local, protocolICMPv6, testEcho(129, 9, 1)),
		"ESP":                    testIPv6(remote6, local6, 50, make([]byte, 16)),
		"IPv4 first fragment":    mf,
		"IPv4 later fragment":    offset,
		"IPv6 fragment":          fragment6,
		"length mismatch":        badLength,
		"trailing bytes":         padded,
		"truncated UDP":          shortUDP,
		"bad header length":      badIHL,
		"IPv6 jumbogram":         append(testIPv6(remote6, local6, 0, nil), make([]byte, 8)...),
		"empty":                  {},
		"unknown version":        {0x50, 0, 0, 0},
		"short IPv6":             testIPv6(remote6, local6, protocolUDP, nil)[:39],
	} {
		if f.admit(packet) {
			t.Errorf("%s was admitted", name)
		}
	}
	// Sanity check: the flows themselves still admit their replies.
	if !f.admit(testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))) ||
		!f.admit(testIPv6(remote6, local6, protocolUDP, testUDP(443, 50000, nil))) {
		t.Fatal("replies on outbound flows were dropped")
	}
	checkFilter(t, f)
}

func TestInboundFilterEcho(t *testing.T) {
	f, now := testFilter(maxTrackedFlows)
	f.recordOutbound([][]byte{
		testIPv4("198.18.0.7", "203.0.113.5", protocolICMP, testEcho(8, 0x1234, 1)),
		testIPv6("fd12:3456:789a::2", "2001:db8::5", protocolICMPv6, testEcho(128, 0x4321, 1)),
	})
	for _, test := range []struct {
		name   string
		packet []byte
		want   bool
	}{
		{"IPv4 reply", testIPv4("203.0.113.5", "198.18.0.7", protocolICMP, testEcho(0, 0x1234, 1)), true},
		{"IPv4 later sequence", testIPv4("203.0.113.5", "198.18.0.7", protocolICMP, testEcho(0, 0x1234, 7)), true},
		{"IPv4 other identifier", testIPv4("203.0.113.5", "198.18.0.7", protocolICMP, testEcho(0, 0x1235, 1)), false},
		{"IPv4 other host", testIPv4("203.0.113.6", "198.18.0.7", protocolICMP, testEcho(0, 0x1234, 1)), false},
		{"IPv4 echo request back", testIPv4("203.0.113.5", "198.18.0.7", protocolICMP, testEcho(8, 0x1234, 1)), false},
		{"IPv6 reply", testIPv6("2001:db8::5", "fd12:3456:789a::2", protocolICMPv6, testEcho(129, 0x4321, 1)), true},
		{"IPv6 other identifier", testIPv6("2001:db8::5", "fd12:3456:789a::2", protocolICMPv6, testEcho(129, 0x1234, 1)), false},
		{"IPv6 short message", testIPv6("2001:db8::5", "fd12:3456:789a::2", protocolICMPv6, testEcho(129, 0x4321, 1)[:6]), false},
	} {
		if got := f.admit(test.packet); got != test.want {
			t.Errorf("%s: admitted %v, want %v", test.name, got, test.want)
		}
	}
	*now = echoFlowIdle + time.Nanosecond
	if f.admit(testIPv4("203.0.113.5", "198.18.0.7", protocolICMP, testEcho(0, 0x1234, 1))) {
		t.Fatal("echo reply admitted after the echo flow expired")
	}
}

func TestInboundFilterICMPErrors(t *testing.T) {
	const local, remote, router = "198.18.0.7", "203.0.113.5", "192.0.2.1"
	const local6, remote6, router6 = "fd12:3456:789a::2", "2001:db8::5", "2001:db8:ffff::1"
	udpOut := testIPv4(local, remote, protocolUDP, testUDP(50000, 3478, make([]byte, 100)))
	tcpOut := testIPv4(local, remote, protocolTCP, append(testTCP(50001, 443, tcpACK), make([]byte, 1200)...))
	echoOut := testIPv4(local, remote, protocolICMP, testEcho(8, 77, 1))
	tcp6Out := testIPv6(local6, remote6, protocolTCP, append(testTCP(50002, 443, tcpACK), make([]byte, 1200)...))
	echo6Out := testIPv6(local6, remote6, protocolICMPv6, testEcho(128, 88, 1))
	f, _ := testFilter(maxTrackedFlows)
	f.recordOutbound([][]byte{udpOut, tcpOut, echoOut, tcp6Out, echo6Out})

	unknownOut := testIPv4(local, remote, protocolUDP, testUDP(50009, 3478, nil))
	otherSource := testIPv4("198.18.0.8", remote, protocolUDP, testUDP(50000, 3478, nil))
	quotedFragment := append([]byte(nil), udpOut[:28]...)
	quotedFragment[6] = 0x20
	nestedError := testIPv4(local, remote, protocolICMP, testICMP(3, 3, 0, udpOut[:28]))
	quotedReply := testIPv4(local, remote, protocolICMP, testEcho(0, 77, 1))

	for _, test := range []struct {
		name   string
		packet []byte
		want   bool
	}{
		{"port unreachable quoting 8 bytes", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, udpOut[:28])), true},
		{"port unreachable quoting all", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, udpOut)), true},
		{"fragmentation needed from a router", testIPv4(router, local, protocolICMP, testICMP(3, 4, 1280, tcpOut[:28])), true},
		{"time exceeded quoting ports only", testIPv4(router, local, protocolICMP, testICMP(11, 0, 0, tcpOut[:24])), true},
		{"parameter problem", testIPv4(router, local, protocolICMP, testICMP(12, 0, 0, udpOut[:28])), true},
		{"unreachable quoting an echo request", testIPv4(router, local, protocolICMP, testICMP(3, 1, 0, echoOut[:28])), true},
		{"quoting an unknown flow", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, unknownOut)), false},
		{"quoting another source", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, otherSource)), false},
		{"sent to another address", testIPv4(remote, "198.18.0.8", protocolICMP, testICMP(3, 3, 0, udpOut[:28])), false},
		{"quoting too few bytes", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, udpOut[:23])), false},
		{"quoting a truncated header", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, udpOut[:19])), false},
		{"quoting a fragment", testIPv4(remote, local, protocolICMP, testICMP(3, 3, 0, quotedFragment)), false},
		{"quoting an ICMP error", testIPv4(router, local, protocolICMP, testICMP(3, 3, 0, nestedError[:28])), false},
		{"quoting an echo reply", testIPv4(router, local, protocolICMP, testICMP(3, 3, 0, quotedReply)), false},
		{"quoting IPv6 in ICMPv4", testIPv4(router, local, protocolICMP, testICMP(3, 3, 0, tcp6Out[:48])), false},
		{"short ICMP header", testIPv4(router, local, protocolICMP, testICMP(3, 3, 0, nil)[:6]), false},
		{"redirect quoting a live flow", testIPv4(router, local, protocolICMP, testICMP(5, 1, 0, udpOut[:28])), false},
		{"packet too big", testIPv6(router6, local6, protocolICMPv6, testICMP(2, 0, 1280, tcp6Out[:48])), true},
		{"ICMPv6 unreachable quoting all", testIPv6(remote6, local6, protocolICMPv6, testICMP(1, 4, 0, tcp6Out)), true},
		{"ICMPv6 time exceeded quoting echo", testIPv6(router6, local6, protocolICMPv6, testICMP(3, 0, 0, echo6Out)), true},
		{"ICMPv6 parameter problem", testIPv6(router6, local6, protocolICMPv6, testICMP(4, 0, 40, tcp6Out[:48])), true},
		{"ICMPv6 quoting another port", testIPv6(router6, local6, protocolICMPv6, testICMP(2, 0, 1280, testIPv6(local6, remote6, protocolTCP, testTCP(50003, 443, tcpACK)))), false},
		{"ICMPv6 quoting IPv4", testIPv6(router6, local6, protocolICMPv6, testICMP(1, 4, 0, udpOut)), false},
		{"ICMPv6 quoting a truncated header", testIPv6(router6, local6, protocolICMPv6, testICMP(1, 4, 0, tcp6Out[:39])), false},
	} {
		if got := f.admit(test.packet); got != test.want {
			t.Errorf("%s: admitted %v, want %v", test.name, got, test.want)
		}
	}
}

func TestInboundFilterExpiry(t *testing.T) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	udpOut := testIPv4(local, remote, protocolUDP, testUDP(50000, 443, nil))
	udpIn := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, nil))
	tcpOut := testIPv4(local, remote, protocolTCP, testTCP(50001, 443, tcpACK))
	tcpIn := testIPv4(remote, local, protocolTCP, testTCP(443, 50001, tcpACK))
	f, now := testFilter(maxTrackedFlows)
	f.recordOutbound([][]byte{udpOut, tcpOut})

	*now = udpFlowIdle
	if !f.admit(udpIn) || !f.admit(tcpIn) {
		t.Fatal("replies dropped within the idle timeout")
	}
	// Inbound packets never refresh a flow.
	*now = udpFlowIdle + time.Nanosecond
	if f.admit(udpIn) {
		t.Fatal("UDP reply admitted after the idle timeout")
	}
	if !f.admit(tcpIn) {
		t.Fatal("TCP reply dropped within its idle timeout")
	}
	// The device sending again revives the flow.
	f.recordOutbound([][]byte{udpOut})
	*now += udpFlowIdle
	if !f.admit(udpIn) {
		t.Fatal("UDP reply dropped after the device refreshed the flow")
	}
	*now = tcpFlowIdle + time.Nanosecond
	if f.admit(tcpIn) {
		t.Fatal("TCP reply admitted after the idle timeout")
	}
	// Recording a new flow removes both expired flows.
	f.recordOutbound([][]byte{testIPv4(local, remote, protocolUDP, testUDP(50002, 443, nil))})
	checkFilter(t, f)
	if len(f.index) != 1 {
		t.Fatalf("table holds %d flows, want 1", len(f.index))
	}
}

func TestInboundFilterEviction(t *testing.T) {
	const local, remote = "198.18.0.7", "203.0.113.5"
	udpOut := func(port uint16) []byte { return testIPv4(local, remote, protocolUDP, testUDP(port, 443, nil)) }
	udpIn := func(port uint16) []byte { return testIPv4(remote, local, protocolUDP, testUDP(443, port, nil)) }

	t.Run("least recently active", func(t *testing.T) {
		f, now := testFilter(3)
		for port := uint16(1); port <= 3; port++ {
			*now += time.Second
			f.recordOutbound([][]byte{udpOut(port)})
		}
		*now += time.Second
		f.recordOutbound([][]byte{udpOut(1)}) // Refresh flow 1.
		*now += time.Second
		f.recordOutbound([][]byte{udpOut(4)})
		checkFilter(t, f)
		for port, want := range map[uint16]bool{1: true, 2: false, 3: true, 4: true} {
			if got := f.admit(udpIn(port)); got != want {
				t.Errorf("flow %d admitted %v, want %v", port, got, want)
			}
		}
	})

	t.Run("expired before active", func(t *testing.T) {
		f, now := testFilter(2)
		f.recordOutbound([][]byte{testIPv4(local, remote, protocolTCP, testTCP(1, 443, tcpACK))})
		*now += time.Second
		f.recordOutbound([][]byte{udpOut(1)})
		// The UDP flow has expired; the older TCP flow has not.
		*now = udpFlowIdle + 2*time.Second
		f.recordOutbound([][]byte{udpOut(2)})
		checkFilter(t, f)
		if !f.admit(testIPv4(remote, local, protocolTCP, testTCP(443, 1, tcpACK))) || !f.admit(udpIn(2)) {
			t.Fatal("a live flow was evicted while an expired one remained")
		}
	})

	t.Run("across classes", func(t *testing.T) {
		f, now := testFilter(2)
		f.recordOutbound([][]byte{testIPv4(local, remote, protocolICMP, testEcho(8, 5, 1))})
		*now += time.Second
		f.recordOutbound([][]byte{testIPv4(local, remote, protocolTCP, testTCP(1, 443, tcpACK))})
		*now += time.Second
		f.recordOutbound([][]byte{udpOut(1)})
		checkFilter(t, f)
		if f.admit(testIPv4(remote, local, protocolICMP, testEcho(0, 5, 1))) {
			t.Fatal("the least recently active flow survived eviction")
		}
		if !f.admit(testIPv4(remote, local, protocolTCP, testTCP(443, 1, tcpACK))) || !f.admit(udpIn(1)) {
			t.Fatal("a more recent flow was evicted")
		}
	})

	t.Run("default bound", func(t *testing.T) {
		f, now := testFilter(maxTrackedFlows)
		batch := make([][]byte, 0, maxBatchPackets)
		for i := range maxTrackedFlows + 3000 {
			*now += time.Millisecond
			source := fmt.Sprintf("198.18.%d.%d", i>>8&0xff, i&0xff)
			batch = append(batch, testIPv4(source, remote, protocolUDP, testUDP(uint16(i), 443, nil)))
			if len(batch) == cap(batch) {
				f.recordOutbound(batch)
				batch = batch[:0]
			}
		}
		f.recordOutbound(batch)
		checkFilter(t, f)
		if len(f.index) != maxTrackedFlows || len(f.entries) != maxTrackedFlows {
			t.Fatalf("table holds %d flows in %d entries, want %d", len(f.index), len(f.entries), maxTrackedFlows)
		}
		newest := maxTrackedFlows + 3000 - 1
		if f.admit(testIPv4(remote, "198.18.0.0", protocolUDP, testUDP(443, 0, nil))) {
			t.Fatal("the oldest flow survived eviction")
		}
		if !f.admit(testIPv4(remote, fmt.Sprintf("198.18.%d.%d", newest>>8&0xff, newest&0xff), protocolUDP, testUDP(443, uint16(newest), nil))) {
			t.Fatal("the newest flow was evicted")
		}
	})
}

func TestInboundFilterConcurrentUse(t *testing.T) {
	f := newInboundFilter(64)
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 500 {
				port := uint16(worker*1000 + i%100)
				f.recordOutbound([][]byte{testIPv4("198.18.0.7", "203.0.113.5", protocolUDP, testUDP(port, 443, nil))})
			}
		}()
		go func() {
			defer wg.Done()
			for i := range 500 {
				port := uint16(worker*1000 + i%100)
				f.admit(testIPv4("203.0.113.5", "198.18.0.7", protocolUDP, testUDP(443, port, nil)))
			}
		}()
	}
	wg.Wait()
	checkFilter(t, f)
}

func BenchmarkInboundFilterAdmit(b *testing.B) {
	f := newInboundFilter(maxTrackedFlows)
	f.recordOutbound([][]byte{testIPv4("198.18.0.7", "203.0.113.5", protocolUDP, testUDP(50000, 443, nil))})
	reply := testIPv4("203.0.113.5", "198.18.0.7", protocolUDP, testUDP(443, 50000, make([]byte, 1200)))
	b.ReportAllocs()
	for b.Loop() {
		if !f.admit(reply) {
			b.Fatal("reply dropped")
		}
	}
}
