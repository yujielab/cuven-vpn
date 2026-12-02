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
		switch r.IntN(12) {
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

// check verifies the safety properties of one thinning: the output is a subsequence of the input in order; every
// dropped packet is a pure ACK; the nearest later TCP packet of its flow in its window is a kept pure ACK with the same
// sequence number, window and option layout and a strictly higher acknowledgment number.
func check(t *testing.T, in, out [][]byte) {
	t.Helper()
	keptAt := map[*byte]bool{}
	j := 0
	for _, p := range out {
		for j < len(in) && &in[j][0] != &p[0] {
			j++
		}
		if j == len(in) {
			t.Fatal("output is not an ordered subsequence of the input")
		}
		keptAt[&p[0]] = true
		j++
	}
	for i, p := range in {
		if keptAt[&p[0]] {
			continue
		}
		l4, ok := tcpOffset(p)
		if !ok {
			t.Fatalf("dropped non-TCP packet %d", i)
		}
		mine, isPure := pureAck(p, l4)
		if !isPure {
			t.Fatalf("dropped packet %d that is not a pure ACK", i)
		}
		end := (i/window + 1) * window
		found := false
		for k := i + 1; k < min(end, len(in)); k++ {
			l, ok := tcpOffset(in[k])
			if !ok || !sameFlow(p, l4, in[k], l) {
				continue
			}
			other, isPure := pureAck(in[k], l)
			if !isPure {
				t.Fatalf("dropped packet %d across a non-ACK segment of its flow at %d", i, k)
			}
			if !keptAt[&in[k][0]] {
				continue // itself superseded later; the chain ends at a kept one
			}
			if !supersedes(&other, &mine) {
				t.Fatalf("dropped packet %d, but the kept ACK %d does not supersede it", i, k)
			}
			found = true
			break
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
