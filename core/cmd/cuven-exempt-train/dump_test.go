package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The dump holds exactly the labels training uses, with the right generator names; nothing is printed.
func TestDumpSynthetic(t *testing.T) {
	dir := t.TempDir()
	train, val, err := dumpSynthetic(dir, 1)
	if err != nil || train != syntheticN || val != syntheticVal {
		t.Fatalf("%d %d %v", train, val, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "synthetic-train.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	want := synthetic(2, syntheticN)
	if len(lines) != syntheticN+1 {
		t.Fatalf("%d lines", len(lines))
	}
	for i, line := range lines[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || fields[0] != want[i] || fields[1] != generatorNames[i%6] || fields[2] != "1" {
			t.Fatalf("line %d differs from the training labels", i+2)
		}
	}
}
