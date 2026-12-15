package modules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The extension's import reads JSON nobody has authenticated yet: the blob, and a package before its signature is
// checked. Megabytes of empty objects must fail in a few MiB, not decode into millions of structs, and leave the
// built-in modules in use.
func TestImportFloodFailsClosed(t *testing.T) {
	flood := func(prefix string, n int, suffix string) []byte {
		var b bytes.Buffer
		b.WriteString(prefix)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("{}")
		}
		b.WriteString(suffix)
		return b.Bytes()
	}
	pkg := flood(`{"format":"cuven-module","v":1,"cases":[`, 700_000, `]}`)
	pkgBlob, err := json.Marshal(map[string]any{
		"v": 1, "indexes": []map[string]string{{"index": "e30=", "sig": "e30="}},
		"packages": []map[string]any{{"index": 0, "data": base64.StdEncoding.EncodeToString(pkg)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	longNumber := base64.StdEncoding.EncodeToString([]byte(`{"format":"cuven-module","v":` + strings.Repeat("9", 5_000_000) + `}`))
	headFlood := base64.StdEncoding.EncodeToString(flood(`{"v":1,"seq":1,"modules":[`, 80_000, `]}`))
	for name, blob := range map[string][]byte{
		"head":         []byte(`{"v":1,"indexes":[],"packages":[],"head":{"index":"` + headFlood + `","sig":"e30="}}`),
		"head+package": []byte(`{"v":1,"indexes":[{"index":"e30=","sig":"e30="}],"packages":[{"index":0,"data":"e30="}],"head":{"index":"` + headFlood + `","sig":"e30="}}`),
		"long number":  []byte(`{"v":1,"indexes":[{"index":"e30=","sig":"e30="}],"packages":[{"index":0,"data":"` + longNumber + `"}]}`),
		"indexes":      flood(`{"v":1,"indexes":[`, 1_000_000, `],"packages":[]}`),
		"packages":     flood(`{"v":1,"indexes":[],"packages":[`, 1_000_000, `]}`),
		"cases":        pkgBlob,
	} {
		t.Run(name, func(t *testing.T) {
			if len(blob) > MaxImportSize {
				t.Fatalf("the probe is %d bytes, over the import limit", len(blob))
			}
			pub := newPublisher(t)
			r, err := Open(Options{Dir: t.TempDir(), Keys: pub.keys(), Now: func() time.Time { return testNow }})
			if err != nil {
				t.Fatal(err)
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			_, err = r.ImportWithFloor(blob, 0)
			runtime.ReadMemStats(&after)
			// A blob without packages is built-ins everywhere: its bad head is ignored, not an error.
			if err == nil && name != "head" {
				t.Fatal("the flood was accepted")
			}
			// The blob itself, base64-decoded once, plus small change.
			if got := after.TotalAlloc - before.TotalAlloc; got > uint64(len(blob))+4<<20 {
				t.Fatalf("%d-byte blob: import allocated %.1f MiB", len(blob), float64(got)/(1<<20))
			}
			for _, e := range listLegacy(r) {
				if e.Status != StatusBuiltin && e.Status != StatusFallback {
					t.Errorf("%s is %s", e.ID, e.Status)
				}
			}
		})
	}
}

// One genuine signed index named by many empty packages costs one verification and one parse, not one per package.
func TestImportReplayedIndex(t *testing.T) {
	pub := newPublisher(t)
	pub.add(Shaper, 2, shaperFiles(t, 0.75), nil)
	index, sig := pub.publish()
	signed := map[string][]byte{"index": index, "sig": sig}
	packages := make([]map[string]any, 1000)
	for i := range packages {
		packages[i] = map[string]any{"index": 0, "data": ""}
	}
	blob, err := json.Marshal(map[string]any{"v": 1, "indexes": []any{signed}, "packages": packages, "head": signed})
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(Options{Dir: t.TempDir(), Keys: pub.keys(), Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	checks := indexChecks.Load()
	if _, err := r.ImportWithFloor(blob, 0); err == nil {
		t.Fatal("empty packages were accepted")
	}
	if got := indexChecks.Load() - checks; got != 1 {
		t.Fatalf("%d packages over one index: %d verifications", len(packages), got)
	}
}
