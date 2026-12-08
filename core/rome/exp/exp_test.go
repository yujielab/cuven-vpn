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
