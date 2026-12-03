package modules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"runtime"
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
	for name, blob := range map[string][]byte{
		"indexes":  flood(`{"v":1,"indexes":[`, 1_000_000, `],"packages":[]}`),
		"packages": flood(`{"v":1,"indexes":[],"packages":[`, 1_000_000, `]}`),
		"cases":    pkgBlob,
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
			if err == nil {
				t.Fatal("the flood was accepted")
			}
			// The blob itself, base64-decoded once, plus small change.
			if got := after.TotalAlloc - before.TotalAlloc; got > uint64(len(blob))+4<<20 {
				t.Fatalf("%d-byte blob: import allocated %.1f MiB", len(blob), float64(got)/(1<<20))
			}
			for _, e := range r.List() {
				if e.Status != StatusBuiltin && e.Status != StatusFallback {
					t.Errorf("%s is %s", e.ID, e.Status)
				}
			}
		})
	}
}
