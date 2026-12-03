package modules

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"testing"
)

// decodeWithDecoder is the strict decoding decodeStrict replaces: a json.Decoder with DisallowUnknownFields and an
// io.EOF check.
func decodeWithDecoder(data []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// strictInputs are package-shaped inputs with every kind of departure decodeStrict must refuse or accept as the
// Decoder did.
var strictInputs = []string{
	`{"format":"cuven-module","v":1,"manifest":{"id":"shaper","version":2},"files":[{"name":"a","sha256":"x","data":"AAEC"}],"cases":[]}`,
	`{"format":"cuven-module","v":1,"extra":1}`,
	`{"manifest":{"id":"shaper","unknown":"x"}}`,
	`{"files":[{"name":"a","DATA":"AAEC"}]}`,
	`{"Format":"cuven-module","V":1}`,
	`{"files":[{"name":"a","other":[1,{"b":2}]}]}`,
	`{"cases":[{"name":"c","window":[{"sent":1,"lost":0}]}]}`,
	`{"cases":[{"name":"c","window":[{"sent":1,"bogus":0}]}]}`,
	`{"cases":[{"name":"c","trace":{"seed":1,"envelopes":2,"limit":0.5}}]}`,
	`{"cases":[{"name":"c","trace":{"seed":1,"what":2}}]}`,
	`{"format":"a\"b\\c","v":1}`,
	`{"format":"x"}`,
	`{"formax":"x"}`,
	`{"format":"x"} {}`,
	`{"format":"x"} `,
	`{"format":"x"`,
	`[]`,
	`null`,
	`{"v":1e3}`,
	`{"manifest":null,"files":null}`,
	` { "format" : "x" , "v" : 1 } `,
}

func TestDecodeStrictMatchesDecoder(t *testing.T) {
	for _, in := range strictInputs {
		var a, b Package
		errA, errB := decodeStrict([]byte(in), &a), decodeWithDecoder([]byte(in), &b)
		if (errA == nil) != (errB == nil) {
			t.Errorf("%s: decodeStrict %v, Decoder %v", in, errA, errB)
		}
	}
	// The other types decodeStrict serves.
	for _, in := range []string{`{"v":1,"seq":2}`, `{"v":1,"seq":2,"x":1}`} {
		var a, b struct {
			V   int    `json:"v"`
			Seq uint64 `json:"seq"`
		}
		if (decodeStrict([]byte(in), &a) == nil) != (decodeWithDecoder([]byte(in), &b) == nil) {
			t.Errorf("%s disagrees", in)
		}
	}
}

func FuzzDecodeStrict(f *testing.F) {
	for _, in := range strictInputs {
		f.Add([]byte(in))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var a, b Package
		errA, errB := decodeStrict(data, &a), decodeWithDecoder(data, &b)
		if (errA == nil) != (errB == nil) {
			t.Fatalf("decodeStrict %v, Decoder %v", errA, errB)
		}
	})
}

// A 1 MiB payload costs about what json.Unmarshal costs, not the Decoder's five times.
func TestDecodeStrictAllocation(t *testing.T) {
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i * 7)
	}
	blob, err := json.Marshal(Package{Format: PackageFormat, V: PackageVersion, Files: []File{{Name: "x", Data: data}}})
	if err != nil {
		t.Fatal(err)
	}
	var p Package
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := decodeStrict(blob, &p); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 3<<19 {
		t.Fatalf("decodeStrict allocated %.2f MiB for a 1 MiB payload", float64(got)/(1<<20))
	}
}
