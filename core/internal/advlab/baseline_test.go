//go:build advlab

package advlab

import (
	"os"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/scorecard"
)

// TestScorecardBaseline is the lab's CI gate (go test -tags advlab): today's figures against the committed
// baseline (testdata/scorecard.json, written by cuven-advlab baseline). No row may be missing, fail its threshold
// or be worse than the baseline beyond its margin.
func TestScorecardBaseline(t *testing.T) {
	file, err := os.Open("testdata/scorecard.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	baseline, err := scorecard.Read(file)
	if err != nil {
		t.Fatal(err)
	}
	current, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range scorecard.Compare(baseline, current) {
		t.Error(p)
	}
	for _, r := range current.Rows {
		t.Logf("%s = %.4f [%.4f, %.4f]", r.ID, r.Value, r.Lo, r.Hi)
	}
}
