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

// TestBuiltin: a built-in switch is on with nothing named, with its default value; name=off turns one off,
// builtin=off turns them all off, and naming one with a value overrides its default.
func TestBuiltin(t *testing.T) {
	t.Cleanup(func() { Set("") })
	Set("")
	if !On("pipeline") || !Builtin("pipeline") || Builtin("pmtu1500") || On("pmtu1500") {
		t.Fatal("defaults")
	}
	if v, ok := Value("ack-every"); !ok || v != "256" {
		t.Fatalf("ack-every=%q %v", v, ok)
	}
	Set("pipeline=off,ack-every=1024")
	if On("pipeline") || !On("early-flows") {
		t.Fatal("name=off")
	}
	if v, _ := Value("ack-every"); v != "1024" {
		t.Fatalf("ack-every=%q", v)
	}
	Set("builtin=off,pmtu1500,udpfec")
	if On("pipeline") || On("ack-every") || !On("pmtu1500") || !On("udpfec") {
		t.Fatal("builtin=off")
	}
}
