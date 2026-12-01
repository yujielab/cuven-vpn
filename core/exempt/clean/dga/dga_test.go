package dga

import "testing"

func TestEmbeddedModelRoundTrip(t *testing.T) {
	m, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var decoded Model
	if err := decoded.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Coefficients != m.Coefficients || decoded.Threshold != m.Threshold || decoded.Trigram != m.Trigram {
		t.Fatal("round trip changed the model")
	}
	if err := decoded.UnmarshalBinary([]byte("nope")); err == nil {
		t.Fatal("bad data accepted")
	}
}

func TestScoring(t *testing.T) {
	m, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Logit("short"); ok {
		t.Fatal("short label scored")
	}
	if _, ok := m.Logit("has_underscore"); ok {
		t.Fatal("label outside the alphabet scored")
	}
	flagged, feature := m.Flag("qzxkvbwmtprjlnhg")
	if !flagged || feature == "" {
		t.Fatalf("random label not flagged (%v, %q)", flagged, feature)
	}
	a, _ := m.Logit("examplestore")
	b, _ := m.Logit("examplestore")
	if a != b {
		t.Fatal("scoring is not deterministic")
	}
}
