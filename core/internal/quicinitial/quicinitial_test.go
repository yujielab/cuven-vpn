package quicinitial

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 9001 Appendix A.1 and RFC 9369 Appendix A.1: keys for the Destination Connection ID 0x8394c8f03e515708.
func TestInitialKeysVectors(t *testing.T) {
	dcid := unhex(t, "8394c8f03e515708")
	for _, tc := range []struct {
		name        string
		version     uint32
		server      bool
		key, iv, hp string
	}{
		{"v1 client", Version1, false, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{"v1 server", Version1, true, "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"},
		{"v2 client", Version2, false, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"},
		{"v2 server", Version2, true, "82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652", "edf6d05c83121201b436e16877593c3a"},
	} {
		k, ok := InitialKeys(tc.version, dcid, tc.server)
		if !ok {
			t.Fatal(tc.name, "not derived")
		}
		if hex.EncodeToString(k.Key[:]) != tc.key || hex.EncodeToString(k.IV[:]) != tc.iv || hex.EncodeToString(k.HP[:]) != tc.hp {
			t.Errorf("%s: key %x iv %x hp %x", tc.name, k.Key, k.IV, k.HP)
		}
	}
	if _, ok := InitialKeys(0xff00001d, dcid, false); ok {
		t.Error("draft version derived")
	}
	if _, ok := InitialKeys(Version1, make([]byte, 21), false); ok {
		t.Error("21-byte connection ID derived")
	}
}

// sealer builds protected client Initial packets, as a QUIC client would, for layouts real stacks rarely produce.
type sealer struct {
	version    uint32
	dcid, scid []byte
	token      []byte
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc0<<56)
}

func cryptoFrame(offset int, data []byte) []byte {
	f := appendVarint([]byte{0x06}, uint64(offset))
	f = appendVarint(f, uint64(len(data)))
	return append(f, data...)
}

// seal returns one Initial packet carrying payload (frames), padded with PADDING frames to at least size bytes.
func (s sealer) seal(t testing.TB, pn uint32, pnLen int, payload []byte, size int) []byte {
	t.Helper()
	k, ok := InitialKeys(s.version, s.dcid, false)
	if !ok {
		t.Fatal("keys")
	}
	typeBits := byte(0)
	if s.version == Version2 {
		typeBits = 1
	}
	header := []byte{0xc0 | typeBits<<4 | byte(pnLen-1)}
	header = binary.BigEndian.AppendUint32(header, s.version)
	header = append(header, byte(len(s.dcid)))
	header = append(header, s.dcid...)
	header = append(header, byte(len(s.scid)))
	header = append(header, s.scid...)
	header = appendVarint(header, uint64(len(s.token)))
	header = append(header, s.token...)
	body := bytes.Clone(payload)
	for len(header)+2+pnLen+len(body)+16 < size || pnLen+len(body) < 4 {
		body = append(body, 0)
	}
	header = appendVarint(header, uint64(pnLen+len(body)+16))
	pnOffset := len(header)
	for i := pnLen - 1; i >= 0; i-- {
		header = append(header, byte(pn>>(8*i)))
	}
	block, _ := aes.NewCipher(k.Key[:])
	aead, _ := cipher.NewGCM(block)
	nonce := k.IV
	for i := range 8 {
		nonce[11-i] ^= byte(uint64(pn) >> (8 * i))
	}
	packet := aead.Seal(bytes.Clone(header), nonce[:], body, header)
	hp, _ := aes.NewCipher(k.HP[:])
	var mask [16]byte
	hp.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet
}

// fakeHello returns a ClientHello handshake message of about size bytes naming host.
func fakeHello(host string, size int) []byte {
	sni := []byte{0, 0} // extension server_name
	entry := append([]byte{0}, binary.BigEndian.AppendUint16(nil, uint16(len(host)))...)
	entry = append(entry, host...)
	list := append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(list)))
	sni = append(sni, list...)
	pad := max(0, size-len(sni)-60)
	padding := append([]byte{0, 21}, binary.BigEndian.AppendUint16(nil, uint16(pad))...)
	padding = append(padding, make([]byte, pad)...)
	exts := append(sni, padding...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	msg := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

func TestOpenSinglePacket(t *testing.T) {
	for _, version := range []uint32{Version1, Version2} {
		s := sealer{version: version, dcid: unhex(t, "8394c8f03e515708"), scid: []byte{1, 2, 3, 4}}
		hello := fakeHello("tracker.example", 300)
		packet := s.seal(t, 0, 1, cryptoFrame(0, hello), 1200)
		original := bytes.Clone(packet)
		var a Assembly
		o := NewOpener()
		if r := o.Open(packet, &a); r != Done {
			t.Fatalf("version %x: %v", version, r)
		}
		if !bytes.Equal(packet, original) {
			t.Fatal("Open modified the datagram")
		}
		if !bytes.Equal(a.Hello(), hello) {
			t.Fatal("hello differs")
		}
		if a.Version() != version || a.Datagrams() != 1 {
			t.Fatal("version or datagram count")
		}
	}
}

// Chrome-style chaos: the hello cut into pieces, sent out of order, with PING and PADDING between them, the pieces
// spread over two datagrams, and the second datagram first.
func TestOpenChaosLayoutAcrossDatagrams(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{9, 8, 7, 6, 5, 4, 3, 2}}
	hello := fakeHello("collector.example", 1800)
	cut := []int{0, 100, 700, 701, 1200, len(hello)}
	piece := func(i int) []byte { return cryptoFrame(cut[i], hello[cut[i]:cut[i+1]]) }
	var first, second []byte
	first = append(first, piece(3)...)
	first = append(first, 0x01, 0x00, 0x00)
	first = append(first, piece(0)...)
	first = append(first, 0x01)
	first = append(first, piece(2)...)
	second = append(second, piece(4)...)
	second = append(second, 0, 0, 0x01)
	second = append(second, piece(1)...)
	d1 := s.seal(t, 1, 2, first, 1250)
	d2 := s.seal(t, 2, 4, second, 1250)
	var a Assembly
	o := NewOpener()
	if r := o.Open(d2, &a); r != More {
		t.Fatalf("second datagram first: %v", r)
	}
	if r := o.Open(d1, &a); r != Done {
		t.Fatalf("then the first: %v", r)
	}
	if !bytes.Equal(a.Hello(), hello) {
		t.Fatal("hello differs")
	}
}

func TestOpenCoalescedAndSkippedPackets(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 1, 1, 1, 1, 1, 1, 1}}
	hello := fakeHello("a.example", 900)
	one := s.seal(t, 0, 1, cryptoFrame(0, hello[:400]), 0)
	two := s.seal(t, 1, 1, cryptoFrame(400, hello[400:]), 0)
	// A 0-RTT packet after the Initials is skipped by its length.
	zeroRTT := []byte{0xd0}
	zeroRTT = binary.BigEndian.AppendUint32(zeroRTT, Version1)
	zeroRTT = append(zeroRTT, 8, 1, 1, 1, 1, 1, 1, 1, 1, 0)
	zeroRTT = appendVarint(zeroRTT, 30)
	zeroRTT = append(zeroRTT, make([]byte, 30)...)
	datagram := append(append(append(one, two...), zeroRTT...), make([]byte, 50)...)
	var a Assembly
	if r := NewOpener().Open(datagram, &a); r != Done || !bytes.Equal(a.Hello(), hello) {
		t.Fatalf("coalesced: %v", r)
	}
}

// After a Retry the client resends its hello under the Retry's connection ID: the assembly restarts.
func TestOpenOtherConnection(t *testing.T) {
	hello := fakeHello("retry.example", 1500)
	before := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	after := sealer{version: Version1, dcid: []byte{8, 7, 6, 5, 4, 3, 2, 1}, token: []byte("retry-token")}
	var a, b Assembly
	o := NewOpener()
	if r := o.Open(before.seal(t, 0, 1, cryptoFrame(0, hello[:1000]), 1200), &a); r != More {
		t.Fatal(r)
	}
	// The connection a Retry starts (or a second connection on the socket pair) is another assembly's.
	retried := after.seal(t, 2, 1, cryptoFrame(0, hello), 1200)
	if r := o.Open(retried, &a); r != OtherConnection {
		t.Fatalf("other connection: %v", r)
	}
	if r := o.Open(retried, &b); r != Done || !bytes.Equal(b.Hello(), hello) {
		t.Fatalf("own assembly: %v", r)
	}
	// The first assembly is untouched and completes on its own connection's data.
	if r := o.Open(before.seal(t, 1, 1, cryptoFrame(1000, hello[1000:]), 1200), &a); r != Done || !bytes.Equal(a.Hello(), hello) {
		t.Fatalf("first connection: %v", r)
	}
	// Done stays per connection: another connection's datagram never reads as Done.
	if r := o.Open(retried, &a); r != OtherConnection {
		t.Fatalf("after Done: %v", r)
	}
	// An unauthenticated Initial for another connection ID is ignored, as a server drops it.
	forged := after.seal(t, 3, 1, cryptoFrame(0, hello), 1200)
	forged[len(forged)-1] ^= 1
	var c Assembly
	if r := o.Open(before.seal(t, 0, 1, cryptoFrame(0, hello[:10]), 1200), &c); r != More {
		t.Fatal(r)
	}
	if r := o.Open(forged, &c); r != More {
		t.Fatalf("forged other connection: %v", r)
	}
	if v, dcid, ok := DCID(retried); !ok || v != Version1 || !bytes.Equal(dcid, after.dcid) {
		t.Fatal("DCID")
	}
}

func TestOpenRefuses(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	hello := fakeHello("x.example", 2000)
	o := NewOpener()

	tampered := s.seal(t, 0, 1, cryptoFrame(0, hello[:500]), 1200)
	tampered[len(tampered)-1] ^= 1
	var a Assembly
	// A server drops an Initial that fails authentication: so does the opener, and the real hello still reads.
	if r := o.Open(tampered, &a); r != NotInitial {
		t.Errorf("tampered tag: %v", r)
	}
	if r := o.Open(s.seal(t, 0, 1, cryptoFrame(0, hello), 1200), &a); r != Done {
		t.Errorf("after a dropped packet: %v", r)
	}

	// A STREAM frame is not allowed in an Initial.
	a.Reset()
	if r := o.Open(s.seal(t, 0, 1, append(cryptoFrame(0, hello[:10]), 0x08, 0, 1, 0xaa), 1200), &a); r != Invalid {
		t.Errorf("stream frame: %v", r)
	}
	// CRYPTO data past MaxCrypto.
	a.Reset()
	if r := o.Open(s.seal(t, 0, 1, cryptoFrame(MaxCrypto-5, make([]byte, 10)), 1200), &a); r != Invalid {
		t.Errorf("past MaxCrypto: %v", r)
	}
	// The first message is not a ClientHello.
	a.Reset()
	if r := o.Open(s.seal(t, 0, 1, cryptoFrame(0, []byte{2, 0, 0, 4, 1, 2, 3, 4}), 1200), &a); r != Invalid {
		t.Errorf("not a ClientHello: %v", r)
	}
	// More than MaxDatagrams datagrams without completing.
	a.Reset()
	for i := range MaxDatagrams {
		r := o.Open(s.seal(t, uint32(i), 1, cryptoFrame(i*10, hello[i*10:i*10+10]), 1200), &a)
		if want := More; i == MaxDatagrams-1 {
			if r != Invalid {
				t.Errorf("datagram %d: %v", i, r)
			}
		} else if r != want {
			t.Errorf("datagram %d: %v", i, r)
		}
	}
	// More disjoint ranges than tracked.
	a.Reset()
	var frames []byte
	for i := range maxRanges + 1 {
		frames = append(frames, cryptoFrame(4+i*20, hello[4+i*20:4+i*20+10])...)
	}
	if r := o.Open(s.seal(t, 0, 1, frames, 1200), &a); r != Invalid {
		t.Errorf("too many ranges: %v", r)
	}
}

func TestOpenNotInitial(t *testing.T) {
	o := NewOpener()
	var a Assembly
	short := append([]byte{0x40}, make([]byte, 40)...)
	unknown := append([]byte{0xc0, 0xff, 0, 0, 0x1d, 0, 0}, make([]byte, 40)...)
	negotiation := append([]byte{0x80, 0, 0, 0, 0, 0, 0}, make([]byte, 8)...)
	for name, d := range map[string][]byte{"short": short, "draft": unknown, "version negotiation": negotiation, "empty": nil, "dns": {0x12, 0x34, 1, 0}} {
		if r := o.Open(d, &a); r != NotInitial {
			t.Errorf("%s: %v", name, r)
		}
	}
	if a.used || a.Datagrams() != 0 {
		t.Error("assembly touched")
	}
}

func TestResetZeroes(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	hello := fakeHello("canary-zeroed.example", 600)
	var a Assembly
	o := NewOpener()
	if o.Open(s.seal(t, 0, 1, cryptoFrame(0, hello), 1200), &a) != Done {
		t.Fatal("open")
	}
	a.Reset()
	if bytes.Contains(a.buf[:], []byte("canary-zeroed")) {
		t.Fatal("assembly kept the name")
	}
	if bytes.Contains(o.scratch[:], []byte("canary-zeroed")) {
		t.Fatal("opener scratch kept the name")
	}
}

func TestOpenAllocations(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	packet := s.seal(t, 0, 1, cryptoFrame(0, fakeHello("alloc.example", 1000)), 1252)
	o := NewOpener()
	a := new(Assembly)
	o.Open(packet, a)
	allocs := testing.AllocsPerRun(100, func() {
		a.Reset()
		if o.Open(packet, a) != Done {
			t.Fatal("open")
		}
	})
	if allocs != 0 {
		t.Errorf("cached connection: %v allocations", allocs)
	}
}

func BenchmarkOpenInitial(b *testing.B) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	o := NewOpener()
	a := new(Assembly)
	b.ReportAllocs()
	// A new connection ID every time (the two-entry cache never hits): the per-connection key derivation is part
	// of the budget (≤ 4 µs per Initial).
	packets := make([][]byte, 64)
	for i := range packets {
		s.dcid = []byte{byte(i), 2, 3, 4, 5, 6, 7, 8}
		packets[i] = s.seal(b, 0, 1, cryptoFrame(0, fakeHello("bench.example", 1000)), 1252)
	}
	i := 0
	for b.Loop() {
		a.Reset()
		if o.Open(packets[i%len(packets)], a) != Done {
			b.Fatal("open")
		}
		i++
	}
}

func BenchmarkOpenInitialCached(b *testing.B) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	packet := s.seal(b, 0, 1, cryptoFrame(0, fakeHello("bench.example", 1000)), 1252)
	o := NewOpener()
	a := new(Assembly)
	b.SetBytes(int64(len(packet)))
	b.ReportAllocs()
	for b.Loop() {
		a.Reset()
		if o.Open(packet, a) != Done {
			b.Fatal("open")
		}
	}
}

func FuzzQUICInitial(f *testing.F) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	hello := fakeHello("fuzz.example", 700)
	f.Add(s.seal(f, 0, 1, cryptoFrame(0, hello), 1200))
	f.Add(s.seal(f, 7, 4, append(cryptoFrame(300, hello[300:]), cryptoFrame(0, hello[:300])...), 1200))
	v2 := sealer{version: Version2, dcid: []byte{3, 3, 3}}
	f.Add(v2.seal(f, 0, 2, cryptoFrame(0, hello), 0))
	f.Add([]byte{0xc0, 0, 0, 0, 1, 8})
	o := NewOpener()
	var a Assembly
	f.Fuzz(func(t *testing.T, data []byte) {
		a.Reset()
		r := o.Open(data, &a)
		if r == Done && len(a.Hello()) < 4 {
			t.Fatal("done without a hello")
		}
		if _, ok := ParseLongHeader(data); ok && r == Invalid && a.Datagrams() == 0 {
			t.Fatal("invalid without an Initial")
		}
	})
}

// FuzzInitialFrames fuzzes the decrypted payload (frames and CRYPTO placement), which FuzzQUICInitial rarely reaches
// past authentication: each input is sealed as a real Initial first.
func FuzzInitialFrames(f *testing.F) {
	hello := fakeHello("frames.example", 500)
	f.Add(cryptoFrame(0, hello))
	f.Add(append(append([]byte{0x01, 0x02, 0, 0, 0, 0}, cryptoFrame(200, hello[200:])...), cryptoFrame(0, hello[:200])...))
	f.Add([]byte{0x03, 5, 0, 1, 0, 2, 1, 0, 0, 0})
	f.Add([]byte{0x1c, 0, 0, 3, 'a', 'b', 'c'})
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	o := NewOpener()
	var a Assembly
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 3000 {
			return
		}
		a.Reset()
		r := o.Open(s.seal(t, 0, 1, payload, 1200), &a)
		if r == NotInitial {
			t.Fatal("a sealed Initial read as not Initial")
		}
		if r == Done {
			h := a.Hello()
			if len(h) < 4 || h[0] != 1 || len(h) > MaxCrypto {
				t.Fatal("bad hello")
			}
		}
	})
}

// Data at an offset must not change (RFC 9000 §2.2) and a server keeps the first copy: so does the assembly, or a
// second copy of the hello with another name would be read in place of the one the server reads.
func TestOpenFirstCopyWins(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	real := fakeHello("tracker.evil", 400)
	fake := fakeHello("benign.okay!", 400)
	o := NewOpener()
	var a Assembly
	if r := o.Open(s.seal(t, 0, 1, append(cryptoFrame(0, real), cryptoFrame(0, fake)...), 1200), &a); r != Done {
		t.Fatal(r)
	}
	if !bytes.Equal(a.Hello(), real) {
		t.Fatal("same packet: the later copy replaced the first")
	}
	a.Reset()
	if r := o.Open(s.seal(t, 0, 1, cryptoFrame(0, real[:len(real)-1]), 1200), &a); r != More {
		t.Fatal(r)
	}
	if r := o.Open(s.seal(t, 1, 1, cryptoFrame(0, fake), 1200), &a); r != Done {
		t.Fatal(r)
	}
	if !bytes.Equal(a.Hello()[:len(real)-1], real[:len(real)-1]) {
		t.Fatal("across datagrams: the later copy replaced the first")
	}
}

// What follows a valid Initial in the datagram cannot hide it: junk, a short-header packet, an Initial for another
// connection ID or one that fails authentication are ignored, as a server ignores them.
func TestOpenIgnoresTrailingPackets(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	other := sealer{version: Version1, dcid: []byte{9, 9, 9, 9}}
	hello := fakeHello("coalesced.example", 300)
	good := s.seal(t, 0, 1, cryptoFrame(0, hello), 0)
	bad := s.seal(t, 1, 1, cryptoFrame(0, fakeHello("other.example", 300)), 0)
	bad[len(bad)-1] ^= 1
	for name, tail := range map[string][]byte{
		"junk":          {0x40, 1, 2, 3},
		"other dcid":    other.seal(t, 0, 1, cryptoFrame(0, fakeHello("other.example", 300)), 0),
		"bad tag":       bad,
		"short packets": append([]byte{0x41}, make([]byte, 60)...),
	} {
		var a Assembly
		if r := NewOpener().Open(append(bytes.Clone(good), tail...), &a); r != Done || !bytes.Equal(a.Hello(), hello) {
			t.Errorf("%s: %v", name, r)
		}
	}
}

// An invalid assembly stays invalid for its connection; another connection gets its own assembly.
func TestOpenInvalidStaysPerConnection(t *testing.T) {
	junk := sealer{version: Version1, dcid: []byte{7, 7, 7, 7}}
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	hello := fakeHello("restart.example", 300)
	o := NewOpener()
	var a Assembly
	if r := o.Open(junk.seal(t, 0, 1, []byte{0x08, 0, 1, 0}, 1200), &a); r != Invalid {
		t.Fatal(r)
	}
	if r := o.Open(s.seal(t, 0, 1, cryptoFrame(0, hello), 1200), &a); r != OtherConnection {
		t.Fatalf("new connection after an invalid one: %v", r)
	}
	var b Assembly
	if r := o.Open(s.seal(t, 0, 1, cryptoFrame(0, hello), 1200), &b); r != Done {
		t.Fatalf("its own assembly: %v", r)
	}
}

// Datagrams that add no CRYPTO bytes (PING, ACK, retransmissions) do not use up the datagram bound.
func TestOpenCountsOnlyNewCrypto(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	hello := fakeHello("pings.example", 300)
	o := NewOpener()
	var a Assembly
	o.Open(s.seal(t, 0, 1, cryptoFrame(0, hello[:100]), 1200), &a)
	for i := range 6 {
		if r := o.Open(s.seal(t, uint32(1+i), 1, append([]byte{0x01}, cryptoFrame(0, hello[:50])...), 1200), &a); r != More {
			t.Fatalf("ping %d: %v", i, r)
		}
	}
	if r := o.Open(s.seal(t, 9, 1, cryptoFrame(100, hello[100:]), 1200), &a); r != Done || a.Datagrams() != 2 {
		t.Fatalf("%v after %d datagrams", r, a.Datagrams())
	}
	if r := o.Open(append([]byte{0x41}, make([]byte, 60)...), &a); r != Done {
		t.Fatalf("after Done: %v", r)
	}
}

// Packet numbers are decoded against the largest so far (RFC 9000 A.3): 0x101 sent in one byte after 0x100.
func TestOpenDecodesPacketNumbers(t *testing.T) {
	s := sealer{version: Version1, dcid: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	hello := fakeHello("pn.example", 300)
	o := NewOpener()
	var a Assembly
	if r := o.Open(s.seal(t, 0x100, 2, cryptoFrame(0, hello[:100]), 1200), &a); r != More {
		t.Fatal(r)
	}
	packet := s.seal(t, 0x101, 1, cryptoFrame(100, hello[100:]), 1200)
	if r := o.Open(packet, &a); r != Done {
		t.Fatalf("one-byte packet number after 0x100: %v", r)
	}
	for _, tc := range []struct {
		largest   int64
		truncated uint64
		bits      int
		want      uint64
	}{{0xa82f30ea, 0x9b32, 16, 0xa82f9b32}, {-1, 0, 8, 0}, {0xff, 0x01, 8, 0x101}, {0x100, 0xff, 8, 0xff}} {
		if got := decodePacketNumber(tc.largest, tc.truncated, tc.bits); got != tc.want {
			t.Errorf("decode(%x, %x, %d) = %x", tc.largest, tc.truncated, tc.bits, got)
		}
	}
}

// Handshake and 0-RTT packets of version 2 (other type bits than version 1) are skipped by their length.
func TestOpenSkipsVersion2Handshake(t *testing.T) {
	s := sealer{version: Version2, dcid: []byte{1, 2, 3, 4}}
	hello := fakeHello("v2.example", 300)
	handshake := []byte{0xf0} // v2 Handshake: type bits 0b11
	handshake = binary.BigEndian.AppendUint32(handshake, Version2)
	handshake = append(handshake, 4, 1, 2, 3, 4, 0)
	handshake = appendVarint(handshake, 40)
	handshake = append(handshake, make([]byte, 40)...)
	datagram := append(handshake, s.seal(t, 0, 3, cryptoFrame(0, hello), 0)...)
	var a Assembly
	if r := NewOpener().Open(datagram, &a); r != Done || !bytes.Equal(a.Hello(), hello) {
		t.Fatal(r)
	}
}
