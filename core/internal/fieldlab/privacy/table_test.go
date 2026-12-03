//go:build fieldlab

package privacy

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRenderTable renders FIELDLAB_OUT/privacy-linux.json (TestMeasure's output) as FIELDLAB_OUT/privacy-linux.md.
func TestRenderTable(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	var all []*Results
	for _, name := range []string{"privacy-linux.json", "privacy-solomon-linux.json"} {
		r, err := LoadResults(filepath.Join(out, name))
		if err != nil {
			continue
		}
		all = append(all, r)
	}
	if out == "" || len(all) == 0 {
		t.Skip("no FIELDLAB_OUT/privacy-linux.json")
	}
	var rows []*Measured
	for _, r := range all {
		rows = append(rows, r.Rows...)
	}
	text := Binaries(all) + "\n" + Table(rows)
	if err := os.WriteFile(filepath.Join(out, "privacy-linux.md"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
