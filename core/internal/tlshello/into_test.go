package tlshello

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseIntoMatchesParse(t *testing.T) {
	var slot [MaxName]byte
	scratch := make([]byte, MaxHello+4)
	for _, name := range []string{"example.com", "a.b.c.example.net", ""} {
		data := clientHello(t, name)
		handshake := data[5:]
		for _, size := range []int{1 << 14, 100, 7} {
			split := records(handshake, size)
			r, info := ParseInto(split, &slot, scratch)
			if r != Done || string(slot[:info.NameLen]) != name || info.Size != len(handshake) {
				t.Fatalf("%q in %d-byte records: %v %q %d", name, size, r, slot[:info.NameLen], info.Size)
			}
			if name != "" && bytes.Contains(scratch, []byte(name)) {
				t.Fatal("scratch kept the name")
			}
			for cut := range len(split) {
				r, _ := ParseInto(split[:cut], &slot, scratch)
				if r != More {
					t.Fatalf("%q prefix %d of %d-byte records: %v", name, cut, size, r)
				}
			}
		}
		if r, info := ParseHandshakeInto(handshake, &slot); r != Done || string(slot[:info.NameLen]) != name {
			t.Fatalf("ParseHandshakeInto %q: %v", name, r)
		}
	}
	if r, _ := ParseInto(records(clientHello(t, "x.example")[5:], 100), &slot, make([]byte, 50)); r != Invalid {
		t.Fatal("a scratch too small must give Invalid")
	}
}

// helloWith builds a ClientHello handshake message with the given extensions (type, data) in order.
func helloWith(exts ...[]byte) []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	var all []byte
	for _, e := range exts {
		all = append(all, e...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(all)))
	body = append(body, all...)
	return append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func ext(kind uint16, data []byte) []byte {
	e := binary.BigEndian.AppendUint16(nil, kind)
	e = binary.BigEndian.AppendUint16(e, uint16(len(data)))
	return append(e, data...)
}

func sniExt(host string) []byte {
	entry := append([]byte{0}, binary.BigEndian.AppendUint16(nil, uint16(len(host)))...)
	entry = append(entry, host...)
	return ext(extServerName, append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...))
}

func TestParseIntoECHAndDuplicates(t *testing.T) {
	var slot [MaxName]byte
	r, info := ParseHandshakeInto(helloWith(sniExt("public.example"), ext(extECH, []byte{0, 1, 2})), &slot)
	if r != Done || !info.ECH || string(slot[:info.NameLen]) != "public.example" {
		t.Fatalf("GREASE ECH: %v %+v", r, info)
	}
	// ECH before the server_name extension: the outer name is still read.
	r, info = ParseHandshakeInto(helloWith(ext(extECH, nil), sniExt("outer.example")), &slot)
	if r != Done || !info.ECH || string(slot[:info.NameLen]) != "outer.example" {
		t.Fatalf("ECH first: %v %+v", r, info)
	}
	if r, _ := ParseHandshakeInto(helloWith(sniExt("a.example"), sniExt("b.example")), &slot); r != Invalid {
		t.Fatal("a duplicate server_name must be Invalid")
	}
	if r, info := ParseHandshakeInto(helloWith(ext(23, nil)), &slot); r != Done || info.NameLen != 0 {
		t.Fatal("no server_name")
	}
	long := bytes.Repeat([]byte("a"), MaxName+1)
	if r, _ := ParseHandshakeInto(helloWith(sniExt(string(long))), &slot); r != Invalid {
		t.Fatal("an over-long name must be Invalid")
	}
}

func TestParseIntoAllocations(t *testing.T) {
	data := clientHello(t, "alloc.example")
	split := records(data[5:], 200)
	var slot [MaxName]byte
	scratch := make([]byte, MaxHello)
	if a := testing.AllocsPerRun(100, func() { ParseInto(data, &slot, scratch); ParseInto(split, &slot, scratch) }); a != 0 {
		t.Fatalf("%v allocations", a)
	}
}

func BenchmarkParseInto(b *testing.B) {
	data := clientHello(b, "bench.example.com")
	var slot [MaxName]byte
	b.ReportAllocs()
	for b.Loop() {
		ParseInto(data, &slot, nil)
	}
}

// FuzzParseInto: the zero-copy reader agrees with Parse wherever Parse completes, and never reports a longer name.
func FuzzParseInto(f *testing.F) {
	f.Add(records(helloWith(sniExt("fuzz.example"), ext(extECH, nil)), 1<<14))
	f.Add(records(helloWith(sniExt("fuzz.example")), 9))
	var slot [MaxName]byte
	scratch := make([]byte, MaxHello+4)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, info := ParseInto(data, &slot, scratch)
		want, sni := Parse(data)
		if r == Done && want == Done && string(slot[:info.NameLen]) != sni {
			t.Fatalf("ParseInto %q, Parse %q", slot[:info.NameLen], sni)
		}
		if r == Done && want != Done && len(sni) <= MaxName {
			// Parse stops at the first record holding the message; ParseInto may not. Both must agree on success.
			if want == More {
				t.Fatalf("ParseInto done where Parse wants more")
			}
		}
		if info.NameLen > MaxName {
			t.Fatal("name too long")
		}
	})
}

// Lead CHANGES on cb3fe0a: the scratch is zeroed on every exit, and a spanning message that is not a ClientHello,
// or announces more than MaxHello, is Invalid before anything is gathered.
func TestParseIntoScratchAndEarlyChecks(t *testing.T) {
	var slot [MaxName]byte
	scratch := make([]byte, MaxHello+4)
	hello := clientHello(t, "zeroed-scratch.example")[5:]
	split := records(hello, 100)
	for cut := 1; cut < len(split); cut += 37 {
		ParseInto(split[:cut], &slot, scratch)
		if bytes.ContainsAny(scratch, "z") && bytes.Contains(scratch, []byte("zeroed")) {
			t.Fatalf("prefix %d left the name in the scratch", cut)
		}
	}
	notHello := records(append([]byte{2, 0, 1, 0}, make([]byte, 256)...), 100)
	if r, _ := ParseInto(notHello, &slot, scratch); r != Invalid {
		t.Fatalf("a spanning non-ClientHello: %v", r)
	}
	huge := records(append([]byte{1, 0x01, 0, 0}, make([]byte, 300)...), 100) // 64 KiB announced
	if r, _ := ParseInto(huge, &slot, scratch); r != Invalid {
		t.Fatalf("an over-size spanning hello: %v", r)
	}
	if r, _ := Parse(huge); r != Invalid {
		t.Fatal("Parse disagrees")
	}
}

// Lead CHANGES on dc3318f: a cut 1 to 4 bytes into any record header (the gather loop's More exit) and a non-handshake
// record after a complete one (its Invalid exit) leave nothing of the hello in the scratch.
func TestParseIntoScratchZeroAtEveryHeaderCut(t *testing.T) {
	var slot [MaxName]byte
	scratch := make([]byte, MaxHello+4)
	hello := clientHello(t, "header-cut-canary.example")[5:]
	const size = 200
	split := records(hello, size)
	for k := 0; k*(size+5) < len(split); k++ {
		for d := 1; d <= 4; d++ {
			cut := k*(size+5) + d
			if cut >= len(split) {
				break
			}
			ParseInto(split[:cut], &slot, scratch)
			if bytes.Contains(scratch, []byte("canary")) {
				t.Fatalf("cut at %d left the name in the scratch", cut)
			}
		}
	}
	// A complete first record holding the SNI, then a record that is not a handshake.
	first := records(hello[:size], size)
	bad := append(append([]byte(nil), first...), 0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5)
	if r, _ := ParseInto(bad, &slot, scratch); r == Done {
		t.Fatal("done")
	}
	if bytes.Contains(scratch, []byte("canary")) {
		t.Fatal("an Invalid exit left the name in the scratch")
	}
}
