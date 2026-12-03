//go:build advlab

package trace

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func sample() *Trace {
	return &Trace{Meta: Meta{Name: "s/1", Label: "cuven-h3", Source: SourceSynthetic, Seed: 4},
		Records: []Record{{T: 0, Dir: Up, Size: 1252, Class: ClassQUICLong}, {T: 30 * time.Millisecond, Dir: Down, Size: 1200,
			Class: ClassQUICLong}, {T: 31 * time.Millisecond, Dir: Up, Size: 40, Class: ClassQUICShort, Flow: 1}}}
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	got, err := Read(&buf)
	if err != nil || got.Meta != sample().Meta || len(got.Records) != 3 || got.Records[2] != sample().Records[2] {
		t.Fatalf("%+v, %v", got, err)
	}
	if up, down := got.Bytes(); up != 1292 || down != 1200 || got.Duration() != 31*time.Millisecond {
		t.Fatal("totals")
	}
}

// TestPrivacyByConstruction: a trace with an address, a name or a payload field added by hand does not load, and
// invalid traces do not validate.
func TestPrivacyByConstruction(t *testing.T) {
	meta := `{"name":"x","label":"l","source":"lab"}` + "\n"
	for _, text := range []string{
		meta + `{"t":0,"d":1,"s":10,"addr":"192.0.2.1"}`,
		meta + `{"t":0,"d":1,"s":100} {"addr":"203.0.113.9:51234","payload":"R0VUIC8="}`,
		`{"name":"x","label":"l","source":"lab"} {"sni":"example.com"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"visit to alice-home.example from 203.0.113.9","label":"l","source":"lab"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"news.example/1","label":"l","source":"lab"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"203.0.113.9","label":"l","source":"lab"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"x","label":"news.example","source":"lab"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"x","label":"l","source":"lab","notes":"` + strings.Repeat("n", 201) + `"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"x","label":"l","source":"lab","sni":"example.com"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		meta + `{"t":0,"d":1,"s":10,"payload":"AAAA"}`,
		meta + `{"t":5,"d":1,"s":10}`,
		meta + `{"t":0,"d":1,"s":10}` + "\n" + `{"t":-1,"d":1,"s":10}`,
		meta + `{"t":0,"d":0,"s":10}`,
		meta + `{"t":0,"d":1,"s":0}`,
		meta + `{"t":0,"d":1,"s":70000}`,
		`{"name":"x","label":"l","source":"dataset"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		`{"name":"x","label":"l","source":"owner"}` + "\n" + `{"t":0,"d":1,"s":10}`,
		"",
	} {
		if _, err := Read(strings.NewReader(text)); err == nil {
			t.Fatalf("loaded %q", text)
		}
	}
}

func TestNormalize(t *testing.T) {
	got := Normalize([]Record{{T: 50, Dir: Up, Size: 1}, {T: 40, Dir: Down, Size: 2}, {T: 60, Dir: Up, Size: 3}})
	if got[0].T != 0 || got[0].Size != 2 || got[2].T != 20 {
		t.Fatalf("%+v", got)
	}
}

func FuzzRead(f *testing.F) {
	var buf bytes.Buffer
	_ = Write(&buf, sample())
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		tr, err := Read(bytes.NewReader(data))
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err := Write(&out, tr); err != nil {
			t.Fatalf("a trace that loaded does not write: %v", err)
		}
	})
}
