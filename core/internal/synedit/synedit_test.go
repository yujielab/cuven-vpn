package synedit

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"
)

// limits is a fixed Limits.
type limits struct {
	https3   bool
	age      time.Duration
	up, down int
}

func (l limits) CarrierLimits() (bool, time.Duration, int, int) { return l.https3, l.age, l.up, l.down }

// short is a settled HTTPS/3 carrier whose limits cannot carry a full envelope in either direction.
var short = limits{https3: true, age: Settle, up: 1300, down: 1300}

// tcpSegment builds a TCP header with flags and options (padded to 4 bytes) and payload.
func tcpSegment(flags byte, options, payload []byte) []byte {
	for len(options)%4 != 0 {
		options = append(options, 0)
	}
	tcp := make([]byte, 20, 20+len(options)+len(payload))
	binary.BigEndian.PutUint16(tcp[0:], 50000)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	binary.BigEndian.PutUint32(tcp[4:], 0x01020304)
	tcp[12] = byte((20+len(options))/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	tcp = append(tcp, options...)
	return append(tcp, payload...)
}

func mssOption(mss uint16) []byte { return []byte{2, 4, byte(mss >> 8), byte(mss)} }

// chromeOptions is a typical SYN's options: MSS, SACK permitted, timestamps, NOP, window scale.
func chromeOptions(mss uint16) []byte {
	o := mssOption(mss)
	o = append(o, 4, 2, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0, 1, 3, 3, 7)
	return o
}

func ipv4(tcp []byte) []byte {
	p := make([]byte, 20, 20+len(tcp))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(20+len(tcp)))
	p[6] = 0x40 // DF
	p[8], p[9] = 64, tcpProtocol
	copy(p[12:16], []byte{10, 7, 0, 2})
	copy(p[16:20], []byte{203, 0, 113, 9})
	p = append(p, tcp...)
	fixChecksum(p)
	return p
}

func ipv6(tcp []byte) []byte {
	p := make([]byte, 40, 40+len(tcp))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(tcp)))
	p[6], p[7] = tcpProtocol, 64
	p[8], p[23] = 0xfd, 2
	p[24], p[39] = 0x20, 9
	p = append(p, tcp...)
	fixChecksum(p)
	return p
}

// checksum computes the TCP checksum of a packet from scratch (pseudo-header included), independently of the
// package's incremental update; a correct segment sums to zero.
func checksum(p []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	var tcp []byte
	if p[0]>>4 == 4 {
		ihl := int(p[0]&0x0f) * 4
		tcp = p[ihl:binary.BigEndian.Uint16(p[2:])]
		add(p[12:20])
	} else {
		tcp = p[40 : 40+int(binary.BigEndian.Uint16(p[4:]))]
		add(p[8:40])
	}
	sum += tcpProtocol + uint32(len(tcp))
	add(tcp)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func fixChecksum(p []byte) {
	tcp := p[40:]
	if p[0]>>4 == 4 {
		tcp = p[int(p[0]&0x0f)*4:]
	}
	tcp[16], tcp[17] = 0, 0
	binary.BigEndian.PutUint16(tcp[16:], checksum(p))
}

func mssOf(p []byte) uint16 {
	tcp := p[40:]
	if p[0]>>4 == 4 {
		tcp = p[int(p[0]&0x0f)*4:]
	}
	return binary.BigEndian.Uint16(tcp[22:24])
}

func TestClampDeviceSYN(t *testing.T) {
	for name, c := range map[string]struct {
		packet []byte
		want   uint16
	}{
		"IPv4": {ipv4(tcpSegment(flagSYN, chromeOptions(1240), nil)), MSSLow4},
		"IPv6": {ipv6(tcpSegment(flagSYN, chromeOptions(1220), nil)), MSSLow6},
	} {
		e := New(short)
		if !e.Outbound(c.packet) || mssOf(c.packet) != c.want || checksum(c.packet) != 0 {
			t.Errorf("%s: MSS %d, checksum residue %#x", name, mssOf(c.packet), checksum(c.packet))
		}
		if examined, clamped := e.Counts(); examined != 1 || clamped != 1 {
			t.Errorf("%s: counts %d %d", name, examined, clamped)
		}
	}
}

func TestClampInboundSYNACK(t *testing.T) {
	p := ipv4(tcpSegment(flagSYN|flagACK, chromeOptions(1460), nil))
	if !New(short).Inbound(p) || mssOf(p) != MSSLow4 || checksum(p) != 0 {
		t.Fatalf("SYN-ACK: MSS %d", mssOf(p))
	}
}

// TestDirections: a device SYN follows the downstream limit, an inbound SYN-ACK the upstream limit.
func TestDirections(t *testing.T) {
	downShort := limits{https3: true, age: Settle, up: FullEnvelope, down: 1300}
	if !New(downShort).Outbound(ipv4(tcpSegment(flagSYN, mssOption(1240), nil))) {
		t.Error("a device SYN with a short downstream was not clamped")
	}
	if New(downShort).Inbound(ipv4(tcpSegment(flagSYN|flagACK, mssOption(1460), nil))) {
		t.Error("a SYN-ACK was clamped although the upstream carries a full envelope")
	}
	upShort := limits{https3: true, age: Settle, up: 1300, down: FullEnvelope}
	if New(upShort).Outbound(ipv4(tcpSegment(flagSYN, mssOption(1240), nil))) {
		t.Error("a device SYN was clamped although the downstream carries a full envelope")
	}
	if !New(upShort).Inbound(ipv4(tcpSegment(flagSYN|flagACK, mssOption(1460), nil))) {
		t.Error("a SYN-ACK with a short upstream was not clamped")
	}
}

// TestLeftAlone: everything outside the rule is byte-identical afterwards.
func TestLeftAlone(t *testing.T) {
	syn := func() []byte { return ipv4(tcpSegment(flagSYN, chromeOptions(1240), nil)) }
	frag := syn()
	binary.BigEndian.PutUint16(frag[6:], 0x2000) // MF
	ext := ipv6(tcpSegment(flagSYN, chromeOptions(1220), nil))
	ext[6] = 0 // hop-by-hop
	for name, c := range map[string]struct {
		limits  Limits
		packet  []byte
		inbound bool
	}{
		"TCP carrier":           {limits{https3: false, age: time.Hour, up: 1300, down: 1300}, syn(), false},
		"not settled":           {limits{https3: true, age: Settle - time.Millisecond, up: 1300, down: 1300}, syn(), false},
		"unknown limit":         {limits{https3: true, age: Settle}, syn(), false},
		"full envelope fits":    {limits{https3: true, age: Settle, up: FullEnvelope, down: FullEnvelope}, syn(), false},
		"MSS already low":       {short, ipv4(tcpSegment(flagSYN, mssOption(1000), nil)), false},
		"MSS equal":             {short, ipv4(tcpSegment(flagSYN, mssOption(MSSLow4), nil)), false},
		"no MSS option":         {short, ipv4(tcpSegment(flagSYN, []byte{4, 2}, nil)), false},
		"ACK":                   {short, ipv4(tcpSegment(flagACK, chromeOptions(1240), nil)), false},
		"data":                  {short, ipv4(tcpSegment(flagACK|0x08, nil, []byte("GET /"))), false},
		"SYN-ACK outbound":      {short, ipv4(tcpSegment(flagSYN|flagACK, chromeOptions(1240), nil)), false},
		"SYN inbound":           {short, syn(), true},
		"SYN with FIN":          {short, ipv4(tcpSegment(flagSYN|0x01, chromeOptions(1240), nil)), false},
		"IPv4 fragment":         {short, frag, false},
		"IPv6 extension header": {short, ext, false},
		"MSS of length 3":       {short, ipv4(tcpSegment(flagSYN, []byte{2, 3, 5, 0}, nil)), false},
		"option past header":    {short, ipv4(tcpSegment(flagSYN, []byte{1, 1, 8, 10, 1, 2}, nil)), false},
		"end before MSS":        {short, ipv4(tcpSegment(flagSYN, append([]byte{0, 0, 0, 0}, mssOption(1240)...), nil)), false},
		"UDP":                   {short, func() []byte { p := syn(); p[9] = 17; return p }(), false},
		"truncated":             {short, syn()[:30], false},
		"empty":                 {short, nil, false},
	} {
		before := bytes.Clone(c.packet)
		e := New(c.limits)
		var changed bool
		if c.inbound {
			changed = e.Inbound(c.packet)
		} else {
			changed = e.Outbound(c.packet)
		}
		if changed || !bytes.Equal(before, c.packet) {
			t.Errorf("%s: changed", name)
		}
	}
	var nilEditor *Editor
	if nilEditor.Outbound(syn()) || New(nil).Outbound(syn()) {
		t.Error("a nil editor or nil limits edited")
	}
}

// TestOddAlignedMSS: an MSS value at an odd offset (after one NOP) still gets a correct checksum.
func TestOddAlignedMSS(t *testing.T) {
	for _, nops := range []int{1, 2, 3} {
		options := append(bytes.Repeat([]byte{1}, nops), mssOption(1460)...)
		for _, p := range [][]byte{ipv4(tcpSegment(flagSYN, options, nil)), ipv6(tcpSegment(flagSYN, options, nil))} {
			if !New(short).Outbound(p) || checksum(p) != 0 {
				t.Fatalf("%d NOPs: clamped with checksum residue %#x", nops, checksum(p))
			}
		}
	}
}

// TestChecksumProperty: for random SYNs of both families with valid checksums, a clamp keeps the checksum valid,
// changes exactly the MSS bytes and the checksum, and never raises the MSS.
func TestChecksumProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		mss := uint16(r.IntN(65536))
		options := append(bytes.Repeat([]byte{1}, r.IntN(4)), mssOption(mss)...)
		if r.IntN(2) == 0 {
			options = append(options, 4, 2, 8, 10, byte(r.Uint32()), byte(r.Uint32()), byte(r.Uint32()), 4, 0, 0, 0, 0)
		}
		payload := make([]byte, r.IntN(3))
		var p []byte
		if r.IntN(2) == 0 {
			p = ipv4(tcpSegment(flagSYN, options, payload))
		} else {
			p = ipv6(tcpSegment(flagSYN, options, payload))
		}
		before := bytes.Clone(p)
		changed := New(short).Outbound(p)
		checkEdit(t, before, p, changed)
		if checksum(p) != 0 {
			t.Fatalf("checksum invalid after the edit of %x", before)
		}
	}
}

// checkEdit asserts the safety properties of any edit: unchanged, or only the MSS lowered to the family's
// constant and the checksum changed.
func checkEdit(t *testing.T, before, after []byte, changed bool) {
	t.Helper()
	diff := 0
	for i := range before {
		if before[i] != after[i] {
			diff++
		}
	}
	if !changed {
		if diff != 0 {
			t.Fatalf("an unreported change of %x", before)
		}
		return
	}
	if diff > 4 {
		t.Fatalf("%d bytes changed in %x", diff, before)
	}
	tcp, low, ok := synSegment(after, false)
	if !ok {
		t.Fatalf("the edited packet is no longer a SYN: %x", after)
	}
	old, _, _ := synSegment(before, false)
	if !bytes.Equal(tcp[:16], old[:16]) || !bytes.Equal(tcp[18:20], old[18:20]) {
		t.Fatalf("the fixed header changed: %x", after)
	}
	found := false
	for i := 20; i+3 < len(tcp); i++ {
		if tcp[i] == 2 && tcp[i+1] == 4 && binary.BigEndian.Uint16(tcp[i+2:]) == low && binary.BigEndian.Uint16(old[i+2:]) > low {
			found = true
		}
	}
	if !found {
		t.Fatalf("no MSS lowered to %d in %x", low, after)
	}
}

func FuzzEdit(f *testing.F) {
	f.Add(ipv4(tcpSegment(flagSYN, chromeOptions(1240), nil)), false)
	f.Add(ipv6(tcpSegment(flagSYN, chromeOptions(1220), nil)), false)
	f.Add(ipv4(tcpSegment(flagSYN|flagACK, chromeOptions(1460), nil)), true)
	f.Add(ipv4(tcpSegment(flagSYN, append([]byte{1}, mssOption(1460)...), []byte{1, 2, 3})), false)
	f.Fuzz(func(t *testing.T, packet []byte, inbound bool) {
		before := bytes.Clone(packet)
		e := New(short)
		var changed bool
		if inbound {
			changed = e.Inbound(packet)
		} else {
			changed = e.Outbound(packet)
		}
		if !changed {
			if !bytes.Equal(before, packet) {
				t.Fatalf("an unreported change of %x", before)
			}
			return
		}
		diff := 0
		for i := range before {
			if before[i] != packet[i] {
				diff++
			}
		}
		if diff > 4 {
			t.Fatalf("%d bytes changed", diff)
		}
		// A packet whose checksum was valid stays valid.
		if checksum(before) == 0 && checksum(packet) != 0 {
			t.Fatalf("a valid checksum became invalid: %x", before)
		}
	})
}

func TestDoesNotAllocate(t *testing.T) {
	e := New(short)
	syn := ipv4(tcpSegment(flagSYN, chromeOptions(1240), nil))
	data := ipv4(tcpSegment(flagACK|0x08, nil, make([]byte, 1000)))
	at := 20 + 20 + 2 // the MSS value
	if n := testing.AllocsPerRun(100, func() {
		binary.BigEndian.PutUint16(syn[at:], 1240)
		e.Outbound(syn)
		e.Outbound(data)
		e.Inbound(data)
	}); n != 0 {
		t.Fatalf("%v allocations per packet set", n)
	}
}

func BenchmarkNonSYN(b *testing.B) {
	e := New(short)
	data := ipv4(tcpSegment(flagACK|0x08, nil, make([]byte, 1200)))
	for b.Loop() {
		e.Outbound(data)
	}
}

func BenchmarkClampSYN(b *testing.B) {
	e := New(short)
	syn := ipv4(tcpSegment(flagSYN, chromeOptions(1240), nil))
	at := 20 + 20 + 2 // the MSS value
	for b.Loop() {
		binary.BigEndian.PutUint16(syn[at:], 1240)
		e.Outbound(syn)
	}
}
