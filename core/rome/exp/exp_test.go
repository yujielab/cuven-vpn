package exp

import "testing"

func TestSet(t *testing.T) {
	t.Cleanup(func() { Set("") })
	if On("a") {
		t.Fatal("on before Set")
	}
	Set(" a, b=3 ,,c= x ")
	if !On("a") || !On("b") || !On("c") || On("d") {
		t.Fatal("membership")
	}
	if v, _ := Value("b"); v != "3" {
		t.Fatalf("b=%q", v)
	}
	if v, _ := Value("c"); v != "x" {
		t.Fatalf("c=%q", v)
	}
	Set("")
	if On("a") {
		t.Fatal("on after clear")
	}
}

func TestTailDup(t *testing.T) {
	t.Cleanup(func() { Set("") })
	for _, tc := range []struct {
		set   string
		rate  float64
		burst int
	}{{"", 0, 0}, {"tail-dup", 0.1, 256 << 10}, {"tail-dup=25", 0.25, 256 << 10}, {"tail-dup=0", 0.1, 256 << 10}, {"tail-dup=x", 0.1, 256 << 10}} {
		Set(tc.set)
		if r, b := TailDup(); r != tc.rate || b != tc.burst {
			t.Errorf("%q: %v %v", tc.set, r, b)
		}
	}
}
