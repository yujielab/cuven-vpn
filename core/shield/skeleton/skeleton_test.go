package skeleton

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"flag"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

var update = flag.String("update", "", "regenerate table.bin from this confusables.txt")

// TestGenerate rebuilds table.bin from Unicode's confusables.txt when -update names it: per code point c with a
// mapping or a decomposition, NFD(map(NFD(c))) (UTS #39 §4 applied per code point; the shield only skeletons
// IDNA-valid labels, which are NFC already).
func TestGenerate(t *testing.T) {
	if *update == "" {
		t.Skip("-update path/to/confusables.txt regenerates the table")
	}
	f, err := os.Open(*update)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mapping := map[rune]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Split(line, ";")
		if len(fields) < 3 {
			continue
		}
		src, err := strconv.ParseUint(strings.TrimSpace(fields[0]), 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		var target []rune
		for _, h := range strings.Fields(fields[1]) {
			v, err := strconv.ParseUint(h, 16, 32)
			if err != nil {
				t.Fatal(err)
			}
			target = append(target, rune(v))
		}
		mapping[rune(src)] = string(target)
	}
	mapString := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if m, ok := mapping[r]; ok {
				b.WriteString(m)
			} else {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	var cps []rune
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		s := string(r)
		nfd := norm.NFD.String(s)
		sk := norm.NFD.String(mapString(nfd))
		// Keep a code point only when the confusable mapping changes it, or when it decomposes to ASCII alone
		// (KELVIN SIGN → K): a skeleton that differs from the label only by canonical decomposition still keeps a
		// combining mark or a non-ASCII letter, so it never equals an ASCII brand's (the shield's only comparison).
		if sk != nfd || nfd != s && isASCII(nfd) {
			mapping[r] = sk
			cps = append(cps, r)
		}
	}
	slices.Sort(cps)
	var head, body bytes.Buffer
	head.WriteString("CVSK\x01")
	binary.Write(&head, binary.BigEndian, uint32(len(cps)))
	for _, r := range cps {
		body.WriteString(mapping[r])
		binary.Write(&head, binary.BigEndian, uint32(r))
		binary.Write(&head, binary.BigEndian, uint32(body.Len()))
	}
	if err := os.WriteFile("table.bin", append(head.Bytes(), body.Bytes()...), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d code points, %d bytes", len(cps), head.Len()+body.Len())
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func skel(t *testing.T, label string) string {
	t.Helper()
	ascii, err := idna.Lookup.ToASCII(label)
	if err != nil {
		t.Fatalf("%q: %v", label, err)
	}
	out := make([]rune, 0, 64)
	if rest, ok := strings.CutPrefix(ascii, "xn--"); ok {
		runes, ok := Decode([]byte(rest), out)
		if !ok {
			t.Fatalf("%q does not decode", ascii)
		}
		sk, _ := Append(make([]byte, 0, 1024), runes)
		return string(sk)
	}
	sk, _ := AppendASCII(make([]byte, 0, 1024), []byte(ascii))
	return string(sk)
}

// Skeleton properties on fictional words only (no real brand is paired with a variant): letters from other scripts
// that confusables.txt maps to Latin letters take the Latin skeleton; a mark that is not mapped keeps a label
// distinct; different words keep different skeletons.
func TestSkeletons(t *testing.T) {
	if Len() < 5000 {
		t.Fatalf("%d mapped code points", Len())
	}
	for _, tc := range [][2]string{
		{"zvоrkel", "zvorkel"}, // U+043E CYRILLIC SMALL LETTER O
		{"qαntrix", "qantrix"}, // U+03B1 GREEK SMALL LETTER ALPHA
		{"m1rvob", "mlrvob"},   // DIGIT ONE
	} {
		if got, want := skel(t, tc[0]), skel(t, tc[1]); got != want {
			t.Errorf("skeleton(%q) = %q, skeleton(%q) = %q", tc[0], got, tc[1], want)
		}
	}
	if skel(t, "zvörkel") == skel(t, "zvorkel") {
		t.Error("an unmapped mark was dropped")
	}
	if skel(t, "zvorkel") == skel(t, "zvorkels") {
		t.Error("different labels share a skeleton")
	}
	// Every mapped code point's skeleton is valid UTF-8 and differs from the code point itself.
	Each(func(r rune, sk []byte) {
		if !utf8.Valid(sk) || string(sk) == string(r) {
			t.Fatalf("U+%04X: %q", r, sk)
		}
	})
}

// RFC 3492 §7.1 sample strings, and agreement with x/net/idna on random labels.
func TestDecodePunycode(t *testing.T) {
	for _, tc := range []struct{ ace, want string }{
		{"egbpdaj6bu4bxfgehfvwxn", "ليهمابتكلموشعربي؟"},
		{"ihqwcrb4cv8a8dqg056pqjye", "他们为什么不说中文"},
		{"Proprostnemluvesky-uyb24dma41a", "Pročprostěnemluvíčesky"},
	} {
		runes, ok := Decode([]byte(tc.ace), make([]rune, 0, 64))
		if !ok {
			t.Fatalf("%s: not decoded", tc.ace)
		}
		if got := string(runes); got != tc.want {
			t.Errorf("%s: %q", tc.ace, got)
		}
	}
	// RFC 3492 sample (L) against x/net/idna's decoder.
	ace := "3B-ww4c5e180e575a65lsy2b"
	want, err := idna.Punycode.ToUnicode("xn--" + strings.ToLower(ace))
	runes, ok := Decode([]byte(ace), make([]rune, 0, 64))
	if err != nil || !ok || strings.ToLower(string(runes)) != strings.ToLower(want) {
		t.Errorf("%s: %q, idna %q %v", ace, string(runes), want, err)
	}
	for _, bad := range []string{"a-", "abc-!!", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"} {
		if _, ok := Decode([]byte(bad), make([]rune, 0, 64)); ok && bad != "a-" {
			t.Errorf("%q decoded", bad)
		}
	}
	if _, ok := Decode([]byte("ihqwcrb4cv8a8dqg056pqjye"), make([]rune, 0, 3)); ok {
		t.Error("decoded past the buffer")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte("ihqwcrb4cv8a8dqg056pqjye"))
	f.Add([]byte("pple-43d"))
	f.Fuzz(func(t *testing.T, ace []byte) {
		out := make([]rune, 0, 64)
		runes, ok := Decode(ace, out)
		if !ok {
			return
		}
		if strings.ToLower(string(ace)) != string(ace) || strings.ContainsRune(string(ace), '.') {
			return
		}
		want, err := idna.Punycode.ToUnicode("xn--" + string(ace))
		if err == nil && string(runes) != want {
			t.Fatalf("%q: %q, idna %q", ace, string(runes), want)
		}
	})
}

func TestNoAllocations(t *testing.T) {
	out := make([]rune, 0, 64)
	dst := make([]byte, 0, 256)
	ace := []byte("80ak6aa92e")
	if a := testing.AllocsPerRun(100, func() {
		runes, _ := Decode(ace, out)
		Append(dst[:0], runes)
		AppendASCII(dst[:0], ace)
	}); a != 0 {
		t.Fatal(a)
	}
}

// A skeleton that would not fit the caller's buffer is refused, the buffer zeroed back to its length: no copy grows.
func TestAppendBounded(t *testing.T) {
	runes := make([]rune, 56)
	for i := range runes {
		runes[i] = 0xFDFA // a code point with a long skeleton
	}
	buf := make([]byte, 0, 256)
	out, ok := Append(buf, runes)
	if ok || len(out) != 0 || cap(out) != 256 {
		t.Fatalf("ok %v len %d cap %d", ok, len(out), cap(out))
	}
	for _, b := range buf[:cap(buf)] {
		if b != 0 {
			t.Fatal("partial skeleton left in the buffer")
		}
	}
	if _, ok := AppendASCII(make([]byte, 0, 3), []byte("abcd")); ok {
		t.Fatal("ASCII past capacity")
	}
}
