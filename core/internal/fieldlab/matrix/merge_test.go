//go:build fieldlab && advlab && linux

package matrix

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// Merge writes the merged scorecards (one per path) and the shared settings next to MATRIX.md, so a merged OUT reads
// as one run's (cuven-copybar), and joins a path's rows from two directories.
func TestMergeWritesScorecards(t *testing.T) {
	a, b, out := t.TempDir(), t.TempDir(), t.TempDir()
	set, _ := json.Marshal(settings{N: 10, ClientCPUs: 2})
	row := func(name string) fieldlab.Row {
		return fieldlab.Row{Key: name, Protocol: name, Runs: []fieldlab.Run{{Seed: 1, Value: 3}}}
	}
	write := func(dir, key string, rows ...fieldlab.Row) {
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), set, 0o644); err != nil {
			t.Fatal(err)
		}
		sc := fieldlab.Scorecard{Commit: "c", Cells: []fieldlab.Cell{{Name: "client CPU per GB, " + key, Rows: rows}}}
		if err := sc.WriteJSON(filepath.Join(dir, "matrix-"+key+".json")); err != nil {
			t.Fatal(err)
		}
	}
	write(a, "clean", row("Rome"), row("hysteria2-bbr"))
	write(a, "loss1", row("Rome"))
	write(b, "clean", row("Rome-socks"))
	if err := Merge([]string{a, b}, out, nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"MATRIX.md", "settings.json", "matrix-clean.json", "matrix-loss1.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	data, _ := os.ReadFile(filepath.Join(out, "matrix-clean.json"))
	var sc fieldlab.Scorecard
	if err := json.Unmarshal(data, &sc); err != nil {
		t.Fatal(err)
	}
	if len(sc.Cells) != 1 || len(sc.Cells[0].Rows) != 3 {
		t.Fatalf("clean: %d cells, rows %+v", len(sc.Cells), sc.Cells)
	}
	// Runs with another client CPU budget do not merge.
	other, _ := json.Marshal(settings{N: 10})
	_ = os.WriteFile(filepath.Join(b, "settings.json"), other, 0o644)
	if err := Merge([]string{a, b}, t.TempDir(), nil); err == nil {
		t.Fatal("runs with different -client-cpus merged")
	}
}
