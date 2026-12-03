package h2lite

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// The reference for these tests is x/net's hpack (a test-only import; h2lite links no x/net code).

func randomString(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		if r.IntN(4) == 0 {
			b[i] = byte(r.IntN(256))
		} else {
			b[i] = "abcdefghijklmnopqrstuvwxyz0123456789-/:.=; "[r.IntN(43)]
		}
	}
	return string(b)
}

func TestHuffmanMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	for i := range 5000 {
		s := randomString(r, r.IntN(64))
		if i < 256 {
			s = string([]byte{byte(i)}) // every symbol alone
		}
		mine := appendHuffman(nil, s)
		if want := hpack.AppendHuffmanString(nil, s); !bytes.Equal(mine, want) {
			t.Fatalf("%q: encoded %x, reference %x", s, mine, want)
		}
		if len(mine) != huffmanLength(s) || uint64(len(mine)) != hpack.HuffmanEncodeLength(s) {
			t.Fatalf("%q: length %d, predicted %d", s, len(mine), huffmanLength(s))
		}
		decoded, err := appendHuffmanDecode(nil, mine, 1<<20)
		if err != nil || string(decoded) != s {
			t.Fatalf("%q: decoded %q, %v", s, decoded, err)
		}
	}
}

func TestHuffmanRejects(t *testing.T) {
	for name, input := range map[string][]byte{
		"padding of 8 bits": append(appendHuffman(nil, "a"), 0xff),
		"padding not ones":  {0x18}, // 'a' (00011) then 000
		"EOS":               {0xff, 0xff, 0xff, 0xff},
	} {
		if _, err := appendHuffmanDecode(nil, input, 100); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := hpack.HuffmanDecodeToString(input); err == nil {
			t.Errorf("%s: the reference accepts it, so the test input is wrong", name)
		}
	}
	if _, err := appendHuffmanDecode(nil, appendHuffman(nil, "abcdef"), 3); !errors.Is(err, errStringTooLong) {
		t.Errorf("limit: %v", err)
	}
}

func randomFields(r *rand.Rand) []HeaderField {
	names := []string{":method", ":path", ":authority", "content-type", "user-agent", "x-custom", "authorization",
		"accept-encoding", "cookie", "cuven-client"}
	var fields []HeaderField
	for range 1 + r.IntN(12) {
		f := HeaderField{Name: names[r.IntN(len(names))], Value: randomString(r, r.IntN(40))}
		switch r.IntN(5) {
		case 0:
			f = staticTable[r.IntN(len(staticTable))]
		case 1:
			f.Name = randomString(r, 1+r.IntN(10))
		}
		f.Sensitive = f.Name == "authorization" && r.IntN(2) == 0
		fields = append(fields, f)
	}
	return fields
}

// TestHPACKInterop encodes with each implementation and decodes with the other over a sequence of blocks sharing
// dynamic tables, with table size changes along the way.
func TestHPACKInterop(t *testing.T) {
	r := rand.New(rand.NewPCG(2, 2))
	for round := range 200 {
		var theirBuf bytes.Buffer
		theirEnc := hpack.NewEncoder(&theirBuf)
		myDec := NewDecoder(4096, 1<<20)
		mine := NewEncoder(4096)
		mine.Huffman = Huffman(r.IntN(3))
		mine.Indexing = Indexing(r.IntN(2))
		theirDec := hpack.NewDecoder(4096, nil)
		for block := range 30 {
			fields := randomFields(r)
			if block%7 == 3 {
				size := uint32(r.IntN(4097))
				theirEnc.SetMaxDynamicTableSize(size)
				mine.SetMaxTableSize(size)
			}
			// x/net → h2lite
			theirBuf.Reset()
			for _, f := range fields {
				if err := theirEnc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value, Sensitive: f.Sensitive}); err != nil {
					t.Fatal(err)
				}
			}
			var got []HeaderField
			if err := myDec.Decode(theirBuf.Bytes(), func(f HeaderField) error { got = append(got, f); return nil }); err != nil {
				t.Fatalf("round %d block %d: decoding the reference's block: %v", round, block, err)
			}
			if !slices.Equal(got, fields) {
				t.Fatalf("round %d block %d: decoded %v, want %v", round, block, got, fields)
			}
			// h2lite → x/net
			encoded := mine.AppendBlock(nil, fields)
			decoded, err := theirDec.DecodeFull(encoded)
			if err != nil {
				t.Fatalf("round %d block %d: the reference cannot decode %x: %v", round, block, encoded, err)
			}
			for i, f := range decoded {
				if f.Name != fields[i].Name || f.Value != fields[i].Value || f.Sensitive != fields[i].Sensitive {
					t.Fatalf("round %d block %d: reference decoded %v, want %v", round, block, decoded, fields)
				}
			}
		}
	}
}

// TestHPACKRFCExamples decodes RFC 7541 C.4 (requests with Huffman coding) in sequence.
func TestHPACKRFCExamples(t *testing.T) {
	blocks := []struct {
		hex  string
		want []HeaderField
	}{
		{"828684418cf1e3c2e5f23a6ba0ab90f4ff", []HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "http"},
			{Name: ":path", Value: "/"}, {Name: ":authority", Value: "www.example.com"}}},
		{"828684be5886a8eb10649cbf", []HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "http"},
			{Name: ":path", Value: "/"}, {Name: ":authority", Value: "www.example.com"}, {Name: "cache-control", Value: "no-cache"}}},
		{"828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf", []HeaderField{{Name: ":method", Value: "GET"},
			{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/index.html"}, {Name: ":authority", Value: "www.example.com"},
			{Name: "custom-key", Value: "custom-value"}}},
	}
	d := NewDecoder(4096, 1<<16)
	for i, b := range blocks {
		raw := make([]byte, len(b.hex)/2)
		for j := range raw {
			raw[j] = unhex(b.hex[2*j])<<4 | unhex(b.hex[2*j+1])
		}
		var got []HeaderField
		if err := d.Decode(raw, func(f HeaderField) error { got = append(got, f); return nil }); err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
		if !slices.Equal(got, b.want) {
			t.Fatalf("block %d: %v", i, got)
		}
	}
	if d.table.size != 164 {
		t.Fatalf("dynamic table size %d, RFC 7541 C.4.3 says 164", d.table.size)
	}
}

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c - 'a' + 10
}

func TestHPACKDecoderLimits(t *testing.T) {
	enc := NewEncoder(4096)
	block := enc.AppendBlock(nil, []HeaderField{{Name: "x", Value: string(make([]byte, 5000))}})
	// One string past the limit: a connection error, as x/net's SetMaxStringLength.
	if err := NewDecoder(4096, 4096).Decode(block, func(HeaderField) error { return nil }); !errors.Is(err, errStringTooLong) ||
		!errors.Is(err, errHPACK) {
		t.Errorf("oversized string: %v", err)
	}
	// A Huffman string whose encoding is past the limit although its decoding is not: refused, as by x/net, which
	// measures the encoded length (3000 bytes of 0x00, 13-bit codes, encode to about 4875).
	value := string(make([]byte, 3000))
	huff := appendHuffman(nil, value)
	raw := append([]byte{0x00, 0x01, 'x'}, appendInt(nil, 0x80, 7, uint64(len(huff)))...)
	raw = append(raw, huff...)
	reference := hpack.NewDecoder(4096, nil)
	reference.SetMaxStringLength(4096)
	if _, err := reference.DecodeFull(raw); !errors.Is(err, hpack.ErrStringLength) {
		t.Fatalf("the reference: %v (the test input is wrong)", err)
	}
	if err := NewDecoder(4096, 4096).Decode(raw, func(HeaderField) error { return nil }); !errors.Is(err, errStringTooLong) {
		t.Errorf("an encoding past the limit: %v", err)
	}
	// Fields within the limit one by one but past it together: decoded to the end, errHeaderListTooLarge.
	block = enc.AppendBlock(nil, []HeaderField{{Name: "a", Value: string(make([]byte, 3000))}, {Name: "b", Value: string(make([]byte, 3000))}})
	emitted := 0
	if err := NewDecoder(4096, 4096).Decode(block, func(HeaderField) error { emitted++; return nil }); !errors.Is(err, errHeaderListTooLarge) || emitted != 1 {
		t.Errorf("oversized list: %v after %d fields", err, emitted)
	}
	for name, block := range map[string][]byte{
		"index 0":                 {0x80},
		"index past the table":    {0xff, 0x00},       // 127
		"size update over limit":  {0x3f, 0xe2, 0x1f}, // 4097
		// After a field, with an entry in the dynamic table (x/net's rule: an empty table allows it).
		"size update after field": {0x40, 0x01, 'a', 0x01, 'b', 0x20},
		"truncated integer":       {0xff, 0x80},
		"overlong integer":        {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		"string past the block":   {0x40, 0x05, 'a'},
	} {
		if err := NewDecoder(4096, 1<<16).Decode(block, func(HeaderField) error { return nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzHPACKDecode(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 3))
	enc := NewEncoder(4096)
	for range 16 {
		f.Add(enc.AppendBlock(nil, randomFields(r)))
	}
	f.Fuzz(func(t *testing.T, block []byte) {
		mine := NewDecoder(4096, 1<<14)
		var got []HeaderField
		myErr := mine.Decode(block, func(f HeaderField) error { got = append(got, f); return nil })
		if mine.table.size > mine.table.max {
			t.Fatalf("dynamic table %d over %d", mine.table.size, mine.table.max)
		}
		// Where the reference decodes successfully within the same limits, so must we, with the same fields.
		theirs := hpack.NewDecoder(4096, nil)
		theirs.SetMaxStringLength(1 << 14)
		fields, theirErr := theirs.DecodeFull(block)
		// A string past the limit is the same error on both sides, whatever else the block holds after it.
		if errors.Is(myErr, errStringTooLong) && theirErr == nil {
			t.Fatalf("h2lite refused a string the reference accepts")
		}
		if errors.Is(theirErr, hpack.ErrStringLength) && myErr == nil {
			t.Fatalf("the reference refused a string past the limit, h2lite accepted the block")
		}
		if theirErr == nil && myErr == nil {
			if len(fields) != len(got) {
				t.Fatalf("%d fields, reference %d", len(got), len(fields))
			}
			for i := range fields {
				if fields[i].Name != got[i].Name || fields[i].Value != got[i].Value {
					t.Fatalf("field %d: %v, reference %v", i, got[i], fields[i])
				}
			}
		}
	})
}
