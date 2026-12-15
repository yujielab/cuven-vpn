package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestREADMEListsEveryExperiment: every row ExperimentalList lists (built in, held or the legacy PQ switch) is named
// in README's 内置功能 section, so a feature never ships without its README text. A row that is registered but not
// listed (its switch not wired yet) needs none until it is listed.
func TestREADMEListsEveryExperiment(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(readme)
	start := strings.Index(text, "\n## 内置功能\n")
	if start < 0 {
		t.Fatal("README has no 内置功能 section")
	}
	end := strings.Index(text[start+1:], "\n## ")
	section := text[start:]
	if end >= 0 {
		section = text[start : start+1+end]
	}
	var rows []struct {
		Title string `json:"title"`
	}
	if err := json.Unmarshal([]byte(ExperimentalList()), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) < 5 {
		t.Fatalf("ExperimentalList lists only %d rows; did its format change?", len(rows))
	}
	for _, row := range rows {
		if !strings.Contains(section, row.Title) {
			t.Errorf("README's 内置功能 section does not name the listed row %q", row.Title)
		}
	}
}
