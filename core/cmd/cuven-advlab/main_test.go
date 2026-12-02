//go:build advlab

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestSynthClassifyCheck(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	for _, c := range [][]string{
		{"synth", "-model", "synthetic-browse", "-n", "20", "-seed", "1", "-out", filepath.Join(dir, "a")},
		{"synth", "-model", "synthetic-bulk", "-n", "20", "-seed", "2", "-out", filepath.Join(dir, "b")},
		{"classify", "-pos", filepath.Join(dir, "a"), "-neg", filepath.Join(dir, "b")},
		{"check", "-baseline", "../../internal/advlab/testdata/scorecard.json"},
	} {
		if err := run(c, &out); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
	}
	if !strings.Contains(out.String(), "AUC 1.0000") || !strings.Contains(out.String(), "no regression") {
		t.Fatalf("%s", out.String())
	}
	if err := run([]string{"bogus"}, &out); err == nil {
		t.Fatal("unknown command accepted")
	}
}
