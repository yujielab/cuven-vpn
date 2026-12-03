package namefeat

import (
	"bytes"
	"go/build"
	"slices"
	"strings"
	"testing"
)

func feats(name string) []uint16 {
	var f Features
	Of(&f, []byte(name))
	return slices.Clone(f.Slice())
}

func TestNormalize(t *testing.T) {
	var buf [MaxName]byte
	for in, want := range map[string]string{
		"WWW.Example.COM.": "www.example.com",
		"a_b-c.cn":         "a_b-c.cn",
		"xn--fiqs8s.cn":    "xn--fiqs8s.cn",
	} {
		got, ok := Normalize(&buf, []byte(in))
		if !ok || string(got) != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", ".", "a..b", ".a", "a b.com", "例子.cn", "a.com..", "a/b.com"} {
		if _, ok := Normalize(&buf, []byte(bad)); ok {
			t.Errorf("Normalize(%q) accepted", bad)
		}
	}
	// A 253-byte suffix that starts at a label keeps every label.
	suffix := strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63) + "." + strings.Repeat("e", 61)
	if got, ok := Normalize(&buf, []byte("a."+suffix)); !ok || string(got) != suffix {
		t.Errorf("label-aligned cut: %d bytes, %v", len(got), ok)
	}
	for _, bad := range []string{strings.Repeat("z", 64) + ".com", strings.Repeat("z", 300), "!!..bad " + strings.Repeat("a", 50) + "." + strings.Repeat("a", 60) + "." + strings.Repeat("a", 60) + "." + strings.Repeat("a", 60) + ".com"} {
		if _, ok := Normalize(&buf, []byte(bad)); ok {
			t.Errorf("Normalize accepted %.20q...", bad)
		}
	}
	long := strings.Repeat("abcdefghi.", 40) + "example.com"
	got, ok := Normalize(&buf, []byte(long))
	if !ok || len(got) > MaxName || !strings.HasSuffix(string(got), "example.com") || got[0] == '.' {
		t.Errorf("long name: %q, %v", got, ok)
	}
}

func TestFeaturesInvariants(t *testing.T) {
	names := []string{
		"example.com", "www.example.com", "gdt.qq.com", "inapps.appsflyer.com",
		"a1b2c3d4e5f6a7b8.cloudfront.net", "x.y.z.w.v.u.t.example.co.uk",
		strings.Repeat("abcdefgh", 7) + "." + strings.Repeat("ijklmnop", 7) + ".example.org",
		"localhost", "_dmarc.example.com",
	}
	for _, n := range names {
		f := feats(n)
		if len(f) == 0 || len(f) > MaxFeatures {
			t.Fatalf("%s: %d features", n, len(f))
		}
		if !slices.IsSorted(f) || len(slices.Compact(slices.Clone(f))) != len(f) {
			t.Fatalf("%s: not sorted and unique: %v", n, f)
		}
		for _, v := range f {
			if v >= Rows {
				t.Fatalf("%s: index %d", n, v)
			}
		}
		if !slices.Equal(f, feats(strings.ToUpper(n)+".")) {
			t.Fatalf("%s: case or trailing dot changes features", n)
		}
	}
	if len(feats("a..b")) != 0 || len(feats("")) != 0 {
		t.Fatal("invalid names give features")
	}
}

// TestGolden pins the schema: changing any hash or feature changes these
// indices, and then Schema must change with every model retrained.
func TestGolden(t *testing.T) {
	if got := feats("gdt.qq.com"); !slices.Equal(got, goldenGDT) {
		t.Fatalf("gdt.qq.com features %#v, golden %#v: the schema changed; bump Schema and retrain every model", got, goldenGDT)
	}
}

var goldenGDT = []uint16{0x35, 0x16d, 0x2c7, 0x398, 0x3b5, 0x478, 0x534, 0x904, 0x937, 0xafa, 0xb2a, 0xb68, 0xbe8, 0xe2b, 0xec5, 0xeeb}

// Shared labels give shared features: the TLD and second-level of two names
// under one registrable domain, the tokens of similar names.
func TestSharedStructure(t *testing.T) {
	a, b := feats("tracker.example.com"), feats("ads.example.com")
	if n := intersect(a, b); n < 3 {
		t.Errorf("siblings share %d features", n)
	}
	c, d := feats("sdk.analytics-collector.com"), feats("api.analytics-gateway.net")
	if n := intersect(c, d); n < 1 {
		t.Errorf("token 'analytics' not shared")
	}
	if n := intersect(feats("qq.com"), feats("qq.cn")); n == len(feats("qq.com")) {
		t.Error("different TLD gives identical features")
	}
}

func intersect(a, b []uint16) int {
	n := 0
	for _, v := range a {
		if _, ok := slices.BinarySearch(b, v); ok {
			n++
		}
	}
	return n
}

func TestNoAllocs(t *testing.T) {
	var f Features
	name := []byte("a1b2c3d4e5f6.metrics.collector.example.co.uk")
	if n := testing.AllocsPerRun(1000, func() { Of(&f, name) }); n != 0 {
		t.Fatalf("%v allocations per name", n)
	}
}

// TestLeafImports keeps the package a standard-library leaf without I/O, so
// the shield may import it.
func TestLeafImports(t *testing.T) {
	p, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Imports) != 0 {
		t.Fatalf("namefeat imports %v; it must import nothing", p.Imports)
	}
}

func BenchmarkOf(b *testing.B) {
	var f Features
	name := []byte("inapps.appsflyer.com")
	for b.Loop() {
		Of(&f, name)
	}
}

func FuzzOf(f *testing.F) {
	for _, s := range []string{"example.com", "a..b", "", strings.Repeat("a.", 200), "xn--fiqs8s.cn."} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, name []byte) {
		orig := bytes.Clone(name)
		var buf [MaxName]byte
		if n, ok := Normalize(&buf, name); ok {
			if len(n) > MaxName || n[0] == '.' || n[len(n)-1] == '.' || !bytes.HasSuffix(bytes.ToLower(bytes.TrimSuffix(name, []byte("."))), n) {
				t.Fatalf("Normalize(%q) = %q", name, n)
			}
		}
		var fs Features
		Of(&fs, name)
		if !bytes.Equal(orig, name) {
			t.Fatal("input modified")
		}
		s := fs.Slice()
		if len(s) > MaxFeatures || !slices.IsSorted(s) {
			t.Fatalf("bad features %v", s)
		}
		for i := 1; i < len(s); i++ {
			if s[i] == s[i-1] {
				t.Fatal("repeat")
			}
		}
		for _, v := range s {
			if v >= Rows {
				t.Fatal("index out of range")
			}
		}
	})
}

func TestOfLabel(t *testing.T) {
	if LabelSchema == Schema {
		t.Fatal("OfLabel and Of share a schema id: models of the two cannot be told apart")
	}
	var f, g Features
	OfLabel(&f, []byte("Example"))
	OfLabel(&g, []byte("example"))
	if f.Count == 0 || f != g {
		t.Fatal("case changes label features")
	}
	for _, bad := range []string{"", "a.b", strings.Repeat("a", 64), "ä"} {
		OfLabel(&f, []byte(bad))
		if f.Count != 0 {
			t.Errorf("%q gives features", bad)
		}
	}
	OfLabel(&f, []byte("abcdefghijklmnopqrstuvwxyz0123456789"))
	if f.Count != MaxFeatures || !slices.IsSorted(f.Slice()) {
		t.Fatalf("long label: %d features", f.Count)
	}
	name := []byte("examplelabel")
	if n := testing.AllocsPerRun(1000, func() { OfLabel(&f, name) }); n != 0 {
		t.Fatalf("%v allocs", n)
	}
}

// TestOfLabelGolden pins OfLabel's features, as TestGolden pins Of's.
func TestOfLabelGolden(t *testing.T) {
	var f Features
	OfLabel(&f, []byte("examplelabel"))
	if got := f.Slice(); !slices.Equal(got, goldenLabel) {
		t.Fatalf("examplelabel features %#v, golden %#v: the label schema changed; bump LabelSchema and retrain every model", got, goldenLabel)
	}
}

var goldenLabel = []uint16{0x48, 0xcd, 0x10d, 0x126, 0x172, 0x1e7, 0x3a2, 0x3f0, 0x433, 0x50f, 0x567, 0x57c, 0x5f0, 0x6fb, 0x86b, 0x89a, 0xa6b, 0xa7f, 0xa8f, 0xb35, 0xb8f, 0xb9d, 0xbcd, 0xbf1, 0xc00, 0xc5d, 0xdae, 0xdfe, 0xec9, 0xecf, 0xf2d, 0xfa3}

func FuzzOfLabel(f *testing.F) {
	f.Add([]byte("examplelabel"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, label []byte) {
		var fs Features
		OfLabel(&fs, label)
		s := fs.Slice()
		if len(s) > MaxFeatures || !slices.IsSorted(s) {
			t.Fatalf("bad features %v", s)
		}
		for i := range s {
			if s[i] >= Rows || (i > 0 && s[i] == s[i-1]) {
				t.Fatal("index out of range or repeated")
			}
		}
	})
}
