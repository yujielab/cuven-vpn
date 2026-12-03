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

func TestLoad(t *testing.T) {
	m, err := Load(embedded)
	if err != nil {
		t.Fatal(err)
	}
	builtin, _ := Default()
	if m.Coefficients != builtin.Coefficients || m.Threshold != builtin.Threshold || m.Bigram != builtin.Bigram {
		t.Fatal("Load of the embedded model differs from Default")
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"truncated":     func(b []byte) []byte { return b[:encodedSize-1] },
		"short bigram":  func(b []byte) []byte { return b[:len(magic)+100] },
		"bad magic":     func(b []byte) []byte { b[0] = 'X'; return b },
		"bad metadata":  func(b []byte) []byte { return append(b[:encodedSize], "{nope"...) },
		"huge metadata": func(b []byte) []byte { return append(b[:encodedSize], make([]byte, MaxMetaSize+1)...) },
		"NaN weight": func(b []byte) []byte {
			at := len(magic) + V*V + V*V*V + (FeatureCount+2)*8
			copy(b[at:], []byte{0, 0, 0, 0, 0, 0, 0xf8, 0x7f})
			return b
		},
		"negative scale": func(b []byte) []byte {
			at := len(magic) + V*V + V*V*V + (FeatureCount+2)*8 + 2*FeatureCount*8
			copy(b[at:], []byte{0, 0, 0, 0, 0, 0, 0xf0, 0xbf})
			return b
		},
	} {
		if _, err := Load(mutate(append([]byte(nil), embedded...))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
