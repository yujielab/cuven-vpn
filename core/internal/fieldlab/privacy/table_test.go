//go:build fieldlab

package privacy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestRenderTable renders FIELDLAB_OUT/privacy-linux.json (TestMeasure's output) as FIELDLAB_OUT/privacy-linux.md.
func TestRenderTable(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	data, err := os.ReadFile(filepath.Join(out, "privacy-linux.json"))
	if out == "" || err != nil {
		t.Skip("no FIELDLAB_OUT/privacy-linux.json")
	}
	var rows []*Measured
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "privacy-linux.md"), []byte(Table(rows)), 0o644); err != nil {
		t.Fatal(err)
	}
}
