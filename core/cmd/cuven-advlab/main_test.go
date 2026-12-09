//go:build advlab

package main

import (
	"bytes"
	"io"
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
	} {
		if err := run(c, &out); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
	}
	// check runs the baseline, which TestScorecardBaseline covers.
	if !strings.Contains(out.String(), "AUC 1.0000") {
		t.Fatalf("%s", out.String())
	}
	if err := run([]string{"bogus"}, &out); err == nil {
		t.Fatal("unknown command accepted")
	}
}

// classify's feature sets, window and data-only flags (final-tell.sh's Reality arm uses them).
func TestClassifyFeatureFlags(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, args := range [][]string{
		{"synth", "-model", "synthetic-browse", "-n", "20", "-seed", "1", "-out", a},
		{"synth", "-model", "synthetic-browse", "-n", "20", "-seed", "2", "-out", b},
	} {
		if err := run(args, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	var out strings.Builder
	if err := run([]string{"classify", "-pos", a, "-neg", b, "-features", "opening,first:4", "-window", "2s", "-data"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "opening: AUC") || !strings.Contains(out.String(), "first:4: AUC") {
		t.Fatalf("output %q", out.String())
	}
	if err := run([]string{"classify", "-pos", a, "-neg", b, "-features", "first:x"}, io.Discard); err == nil {
		t.Fatal("a bad feature set was accepted")
	}
}
