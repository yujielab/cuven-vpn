package ackthin

import (
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"
)

type tcpSpec struct {
	v6         bool
	src, dst   byte // last address byte
	sport      uint16
	dport      uint16
	seq, ack   uint32
	flags      byte
	window     uint16
	payload    int
	options    []byte
	tos        byte
	fragment   uint16
	ipOptions  bool
	protocol   byte
	reserved   byte
	badLength  bool
	timestamps *[2]uint32
}

func build(s tcpSpec) []byte {
	options := slices.Clone(s.options)
	if s.timestamps != nil {
		ts := []byte{1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(ts[4:], s.timestamps[0])
		binary.BigEndian.PutUint32(ts[8:], s.timestamps[1])
		options = append(options, ts...)
	}
	tcp := make([]byte, 20+len(options)+s.payload)
	binary.BigEndian.PutUint16(tcp[0:], s.sport)
	binary.BigEndian.PutUint16(tcp[2:], s.dport)
	binary.BigEndian.PutUint32(tcp[4:], s.seq)
	binary.BigEndian.PutUint32(tcp[8:], s.ack)
	tcp[12] = byte((20+len(options))/4)<<4 | s.reserved
	tcp[13] = s.flags
	binary.BigEndian.PutUint16(tcp[14:], s.window)
	copy(tcp[20:], options)
	protocol := s.protocol
	if protocol == 0 {
		protocol = 6
	}
	var packet []byte
	if s.v6 {
		packet = make([]byte, 40, 40+len(tcp))
		packet[0] = 0x60 | s.tos>>4
		packet[1] = s.tos << 4
		binary.BigEndian.PutUint16(packet[4:], uint16(len(tcp)))
		packet[6] = protocol
		packet[7] = 64
		packet[8], packet[23] = 0xfd, s.src
		packet[24], packet[39] = 0xfd, s.dst
	} else {
		header := 20
		if s.ipOptions {
			header = 24
		}
		packet = make([]byte, header, header+len(tcp))
		packet[0] = 0x40 | byte(header/4)
		packet[1] = s.tos
		binary.BigEndian.PutUint16(packet[2:], uint16(header+len(tcp)))
		binary.BigEndian.PutUint16(packet[6:], s.fragment)
		packet[8], packet[9] = 64, protocol
		packet[12], packet[15] = 10, s.src
		packet[16], packet[19] = 10, s.dst
	}
	packet = append(packet, tcp...)
	if s.badLength {
		packet = append(packet, 0)
	}
	return packet
}

func pure(ackNumber uint32) tcpSpec {
	return tcpSpec{src: 1, dst: 2, sport: 5000, dport: 443, seq: 100, ack: ackNumber, flags: 0x10, window: 512}
}

func thin(packets ...[]byte) []int {
	ids := make(map[*byte]int, len(packets))
	for i, p := range packets {
		ids[&p[0]] = i
	}
	var t Thinner
	out := t.Thin(slices.Clone(packets))
	kept := make([]int, len(out))
	for i, p := range out {
		kept[i] = ids[&p[0]]
	}
	return kept
}

func TestThinDropsSupersededAcks(t *testing.T) {
	got := thin(build(pure(1000)), build(pure(2000)), build(pure(3000)))
	if !slices.Equal(got, []int{2}) {
		t.Fatalf("kept %v, want [2]", got)
	}
}

// TestThinComparesWithTheNearestKeptCandidate pins the package doc: 300 is compared with 400 (the nearest later
// candidate that is kept), not with 200 (dropped), so only 400 remains.
func TestThinComparesWithTheNearestKeptCandidate(t *testing.T) {
	if got := thin(build(pure(300)), build(pure(200)), build(pure(400))); !slices.Equal(got, []int{2}) {
		t.Fatalf("kept %v, want [2]", got)
	}
}

func TestThinKeeps(t *testing.T) {
	with := func(f func(*tcpSpec)) []byte {
		s := pure(1000)
		f(&s)
		return build(s)
	}
	later := build(pure(2000))
	cases := map[string][]byte{
		"duplicate ack":      with(func(s *tcpSpec) { s.ack = 2000 }),
		"higher ack first":   with(func(s *tcpSpec) { s.ack = 3000 }),
		"window update":      with(func(s *tcpSpec) { s.window = 256 }),
		"other sequence":     with(func(s *tcpSpec) { s.seq = 99 }),
		"payload":            with(func(s *tcpSpec) { s.payload = 1 }),
		"push":               with(func(s *tcpSpec) { s.flags = 0x18 }),
		"fin":                with(func(s *tcpSpec) { s.flags = 0x11 }),
		"ece":                with(func(s *tcpSpec) { s.flags = 0x50 }),
		"ns bit":             with(func(s *tcpSpec) { s.reserved = 1 }),
		"sack":               with(func(s *tcpSpec) { s.options = []byte{1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2} }),
		"other flow port":    with(func(s *tcpSpec) { s.sport = 5001 }),
		"other flow addr":    with(func(s *tcpSpec) { s.dst = 3 }),
		"ip options":         with(func(s *tcpSpec) { s.ipOptions = true }),
		"fragment":           with(func(s *tcpSpec) { s.fragment = 0x2000 }),
		"fragment offset":    with(func(s *tcpSpec) { s.fragment = 1 }),
		"ecn ce":             with(func(s *tcpSpec) { s.tos = 3 }),
		"other dscp":         with(func(s *tcpSpec) { s.tos = 0x20 }),
		"udp":                with(func(s *tcpSpec) { s.protocol = 17 }),
		"length mismatch":    with(func(s *tcpSpec) { s.badLength = true }),
		"timestamps vs none": with(func(s *tcpSpec) { s.timestamps = &[2]uint32{1, 2} }),
		"ipv6 vs ipv4":       with(func(s *tcpSpec) { s.v6 = true }),
	}
	for name, first := range cases {
		if got := thin(first, later); !slices.Equal(got, []int{0, 1}) {
			t.Errorf("%s: kept %v, want both", name, got)
		}
	}
}

func TestThinNotAcrossOtherSegments(t *testing.T) {
	data := pure(1500)
	data.payload = 100
	if got := thin(build(pure(1000)), build(data), build(pure(2000))); !slices.Equal(got, []int{0, 1, 2}) {
		t.Fatalf("kept %v, want all three", got)
	}
	// A data segment of another flow does not matter.
	data.sport = 6000
	if got := thin(build(pure(1000)), build(data), build(pure(2000))); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("kept %v, want [1 2]", got)
	}
}

func TestThinTimestampsAndIPv6(t *testing.T) {
	a, b := pure(1000), pure(2000)
	a.timestamps, b.timestamps = &[2]uint32{10, 20}, &[2]uint32{11, 21}
	if got := thin(build(a), build(b)); !slices.Equal(got, []int{1}) {
		t.Fatalf("timestamps: kept %v", got)
	}
	a.v6, b.v6 = true, true
	if got := thin(build(a), build(b)); !slices.Equal(got, []int{1}) {
		t.Fatalf("ipv6: kept %v", got)
	}
	a.tos = 3
	if got := thin(build(a), build(b)); !slices.Equal(got, []int{0, 1}) {
		t.Fatalf("ipv6 ce: kept %v", got)
	}
}

func TestThinSerialWrap(t *testing.T) {
	if got := thin(build(pure(0xffffff00)), build(pure(0x100))); !slices.Equal(got, []int{1}) {
		t.Fatalf("wrap: kept %v", got)
	}
	// 2^31 apart is not "later" in serial arithmetic.
	if got := thin(build(pure(0)), build(pure(0x80000000))); !slices.Equal(got, []int{0, 1}) {
		t.Fatalf("half space: kept %v", got)
	}
}

func TestThinInterleavedFlows(t *testing.T) {
	var packets [][]byte
	for i := range 6 {
		s := pure(uint32(1000 * (i/2 + 1)))
		s.sport = uint16(5000 + i%2)
		packets = append(packets, build(s))
	}
	if got := thin(packets...); !slices.Equal(got, []int{4, 5}) {
		t.Fatalf("kept %v, want [4 5]", got)
	}
}

func TestThinLongBatchInWindows(t *testing.T) {
	var packets [][]byte
	for i := range 130 {
		packets = append(packets, build(pure(uint32(1000+i))))
	}
	// Windows [0,64), [64,128), [128,130): the last of each survives.
	if got := thin(packets...); !slices.Equal(got, []int{63, 127, 129}) {
		t.Fatalf("kept %v", got)
	}
}

func TestThinCounts(t *testing.T) {
	var th Thinner
	th.Thin([][]byte{build(pure(1)), build(pure(2)), build(pure(3))})
	th.Thin([][]byte{build(pure(1))})
	if examined, dropped := th.Counts(); examined != 4 || dropped != 2 {
		t.Fatalf("counts %d %d", examined, dropped)
	}
}

func TestThinDoesNotAllocate(t *testing.T) {
	var th Thinner
	src := make([][]byte, 64)
	for i := range src {
		s := pure(uint32(1000 + i))
		s.sport = uint16(5000 + i%8)
		src[i] = build(s)
	}
	batch := make([][]byte, 64)
	allocs := testing.AllocsPerRun(100, func() {
		copy(batch, src)
		th.Thin(batch)
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per batch", allocs)
	}
}

// randomBatch builds a batch over a few flows with a mix of pure ACKs (some duplicates and window changes), data
// segments, flags and malformed packets, as the property test and the fuzz seed corpus use.
func randomBatch(r *rand.Rand, n int) [][]byte {
	batch := make([][]byte, n)
	acks := map[uint16]uint32{}
	for i := range batch {
		s := pure(0)
		s.sport = uint16(5000 + r.IntN(4))
		s.v6 = s.sport == 5003
		acks[s.sport] += uint32(r.IntN(3)) * 1448
		s.ack = acks[s.sport]
		if r.IntN(8) == 0 {
			s.window = 256
		}
		if r.IntN(4) == 0 {
			s.timestamps = &[2]uint32{uint32(i), 7}
		}
		if s.v6 && r.IntN(6) == 0 {
			s.tos = byte(r.IntN(4)) << 2
		}
		if r.IntN(10) == 0 {
			s.options = [][]byte{{1, 1, 1, 1}, {0, 0, 0, 0}, {1, 0, 0, 0}}[r.IntN(3)]
		}
		if r.IntN(16) == 0 {
			acks[s.sport] -= uint32(r.IntN(2)) << 31
			s.ack = acks[s.sport]
		}
		switch r.IntN(14) {
		case 12:
			s.ipOptions = true
		case 13:
			s.fragment = 1
		case 0:
			s.payload = 1 + r.IntN(100)
		case 1:
			s.flags = 0x11
		case 2:
			s.options = []byte{1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2}
		case 3:
			s.tos = 3
		case 4:
			s.seq++
		}
		batch[i] = build(s)
		if r.IntN(20) == 0 {
			batch[i] = batch[i][:1+r.IntN(len(batch[i])-1)]
		}
	}
	return batch
}

// The reference rule below shares no code with the package: its own parsers, its own supersede test. check holds
// Thin's output to it.

// refFlow reads the flow of any packet that may be TCP: ok is false for non-TCP, unknown is set when it may be TCP
// but its flow cannot be read (then it is a barrier for every flow).
func refFlow(p []byte) (key string, ok, unknown bool) {
	if len(p) == 0 {
		return "", false, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || p[9] != 6 {
			return "", false, false
		}
		ihl := int(p[0]&15) * 4
		if ihl < 20 || len(p) < ihl+4 || binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return "", false, true
		}
		return "4" + string(p[12:20]) + string(p[ihl:ihl+4]), true, false
	case 6:
		if len(p) < 40 {
			return "", false, true
		}
		switch p[6] {
		case 6:
			if len(p) < 44 {
				return "", false, true
			}
			return "6" + string(p[8:40]) + string(p[40:44]), true, false
		case 0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254:
			return "", false, true
		}
	}
	return "", false, false
}

type refAck struct {
	seq, ack uint32
	window   uint16
	class    byte
	layout   string // options with timestamp values removed
	length   int
}

// refPure parses a candidate pure ACK.
func refPure(p []byte) (refAck, bool) {
	var r refAck
	var l4 int
	if len(p) < 20 {
		return r, false
	}
	switch p[0] >> 4 {
	case 4:
		if p[0]&15 != 5 || p[9] != 6 || int(binary.BigEndian.Uint16(p[2:])) != len(p) ||
			binary.BigEndian.Uint16(p[6:])&0x3fff != 0 || p[1]&3 == 3 {
			return r, false
		}
		l4, r.class = 20, p[1]
	case 6:
		if len(p) < 40 || p[6] != 6 || int(binary.BigEndian.Uint16(p[4:]))+40 != len(p) {
			return r, false
		}
		l4, r.class = 40, p[0]<<4|p[1]>>4
		if r.class&3 == 3 {
			return r, false
		}
	default:
		return r, false
	}
	tcp := p[l4:]
	if len(tcp) < 20 || int(tcp[12]>>4)*4 != len(tcp) || tcp[12]&15 != 0 || tcp[13] != 0x10 {
		return r, false
	}
	var layout []byte
	for o := tcp[20:]; len(o) > 0; {
		switch {
		case o[0] == 0:
			layout = append(layout, o...)
			o = nil
		case o[0] == 1:
			layout, o = append(layout, 1), o[1:]
		case o[0] == 8 && len(o) >= 10 && o[1] == 10:
			layout, o = append(layout, 8, 10), o[10:]
		default:
			return r, false
		}
	}
	r.seq, r.ack = binary.BigEndian.Uint32(tcp[4:]), binary.BigEndian.Uint32(tcp[8:])
	r.window, r.layout, r.length = binary.BigEndian.Uint16(tcp[14:]), string(layout), len(p)
	return r, true
}

// check verifies one thinning against the reference rule: the output is an ordered subsequence of the input with
// every packet unchanged; every dropped packet is a candidate pure ACK, not a duplicate of the flow's previous
// candidate in its window, whose nearest later kept same-flow candidate, with no other packet of the flow and no
// unknown-flow barrier in between, has the same sequence number, window, traffic class, option layout and length and
// a strictly higher acknowledgment number.
func check(t *testing.T, in, out [][]byte) {
	t.Helper()
	kept := map[*byte]bool{}
	j := 0
	for _, p := range out {
		for j < len(in) && &in[j][0] != &p[0] {
			j++
		}
		if j == len(in) || len(in[j]) != len(p) {
			t.Fatal("output is not an ordered subsequence of unchanged input packets")
		}
		kept[&p[0]] = true
		j++
	}
	for i, p := range in {
		if kept[&p[0]] {
			continue
		}
		mine, ok := refPure(p)
		if !ok {
			t.Fatalf("dropped packet %d that is not a candidate pure ACK: %x", i, p)
		}
		key, _, _ := refFlow(p)
		start := i / window * window
		end := min(start+window, len(in))
		// Not a duplicate: the previous same-flow packet in the window, with no barrier between, is not a candidate
		// with the same ack.
		for k := i - 1; k >= start; k-- {
			other, ok, unknown := refFlow(in[k])
			if unknown {
				break
			}
			if !ok || other != key {
				continue
			}
			if previous, pure := refPure(in[k]); pure && previous.ack == mine.ack {
				t.Fatalf("dropped duplicate ACK %d (same ack as %d)", i, k)
			}
			break
		}
		found := false
		for k := i + 1; k < end && !found; k++ {
			other, ok, unknown := refFlow(in[k])
			if unknown {
				t.Fatalf("dropped packet %d across an unknown-flow packet %d", i, k)
			}
			if !ok || other != key {
				continue
			}
			later, pure := refPure(in[k])
			if !pure {
				t.Fatalf("dropped packet %d across a same-flow TCP packet %d", i, k)
			}
			if !kept[&in[k][0]] {
				continue // itself superseded; the chain ends at a kept one
			}
			if later.seq != mine.seq || later.window != mine.window || later.class != mine.class ||
				later.layout != mine.layout || later.length != mine.length || int32(later.ack-mine.ack) <= 0 {
				t.Fatalf("dropped packet %d, but the kept ACK %d does not supersede it", i, k)
			}
			found = true
		}
		if !found {
			t.Fatalf("dropped packet %d with no later kept ACK of its flow", i)
		}
	}
}

func TestThinProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var th Thinner
	var dropped int
	for range 20000 {
		in := randomBatch(r, 1+r.IntN(150))
		out := th.Thin(slices.Clone(in))
		check(t, in, out)
		dropped += len(in) - len(out)
	}
	if dropped == 0 {
		t.Fatal("the generator never produced a thinnable batch")
	}
}

func FuzzThin(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 16 {
		var seed []byte
		for _, p := range randomBatch(r, 1+r.IntN(12)) {
			seed = binary.BigEndian.AppendUint16(seed, uint16(len(p)))
			seed = append(seed, p...)
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var in [][]byte
		for len(data) >= 2 {
			n := int(binary.BigEndian.Uint16(data))
			data = data[2:]
			if n == 0 || n > len(data) {
				break
			}
			in = append(in, data[:n:n])
			data = data[n:]
		}
		if len(in) == 0 {
			return
		}
		var th Thinner
		out := th.Thin(slices.Clone(in))
		check(t, in, out)
	})
}

func BenchmarkThin(b *testing.B) {
	r := rand.New(rand.NewPCG(5, 6))
	src := randomBatch(r, 64)
	batch := make([][]byte, 64)
	b.ReportAllocs()
	for b.Loop() {
		copy(batch, src)
		new(Thinner).Thin(batch)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*64), "ns/packet")
}

func TestThinBarriers(t *testing.T) {
	ce := pure(1500)
	ce.seq, ce.payload, ce.tos = 50, 10, 3
	rst := pure(1000)
	rst.flags, rst.ipOptions = 0x04, true
	fragment := pure(1000)
	fragment.fragment = 5
	v6ext := build(tcpSpec{v6: true, src: 9, dst: 9, flags: 0x10})
	v6ext[6] = 0 // a hop-by-hop header in front: the flow cannot be read
	otherFlowCE := ce
	otherFlowCE.sport = 7000
	for name, middle := range map[string][]byte{
		"CE data segment of the flow": build(ce),
		"RST with IP options":         build(rst),
		"non-first fragment":          build(fragment),
		"IPv6 extension header":       v6ext,
	} {
		if got := thin(build(pure(1000)), middle, build(pure(2000))); !slices.Equal(got, []int{0, 1, 2}) {
			t.Errorf("%s: kept %v, want all three", name, got)
		}
	}
	if got := thin(build(pure(1000)), build(otherFlowCE), build(pure(2000))); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("another flow's CE segment: kept %v, want [1 2]", got)
	}
}

func TestThinKeepsDuplicateRuns(t *testing.T) {
	if got := thin(build(pure(1000)), build(pure(1000)), build(pure(1000)), build(pure(2000))); !slices.Equal(got, []int{0, 1, 2, 3}) {
		t.Fatalf("kept %v, want every ACK of the duplicate run", got)
	}
	// After the run, superseded ACKs go again.
	if got := thin(build(pure(500)), build(pure(1000)), build(pure(1000)), build(pure(2000))); !slices.Equal(got, []int{1, 2, 3}) {
		t.Fatalf("kept %v, want [1 2 3]", got)
	}
}

func TestThinIPv6TrafficClass(t *testing.T) {
	a, b := pure(1000), pure(2000)
	a.v6, b.v6 = true, true
	a.tos = 0x20
	if got := thin(build(a), build(b)); !slices.Equal(got, []int{0, 1}) {
		t.Fatalf("kept %v, want both", got)
	}
}
