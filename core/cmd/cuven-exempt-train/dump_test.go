package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// shapes are the label shapes of the six generators, by name: a dump line's generator name must match its label.
var shapes = map[string]*regexp.Regexp{
	"letters":        regexp.MustCompile(`^[a-z]{8,24}$`),
	"alnum":          regexp.MustCompile(`^[a-z0-9]{8,24}$`),
	"hex":            regexp.MustCompile(`^[0-9a-f]{10,32}$`),
	"syllables":      regexp.MustCompile(`^[a-z]{8,19}$`),
	"letters-digits": regexp.MustCompile(`^[a-z]{6,12}[0-9]{2,4}$`),
	"base32":         regexp.MustCompile(`^([a-z2-7]{16}|[a-z2-7]{26})$`),
}

// The dump holds exactly the labels training uses, with the right generator names; nothing is printed.
func TestDumpSynthetic(t *testing.T) {
	dir := t.TempDir()
	train, val, err := dumpSynthetic(dir, 1)
	if err != nil || train != syntheticN || val != syntheticVal {
		t.Fatalf("%d %d %v", train, val, err)
	}
	for _, set := range []struct {
		file string
		want []string
	}{{"synthetic-train.tsv", synthetic(2, syntheticN)}, {"synthetic-val.tsv", synthetic(3, syntheticVal)}} {
		data, err := os.ReadFile(filepath.Join(dir, set.file))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		if len(lines) != len(set.want)+1 {
			t.Fatalf("%s: %d lines", set.file, len(lines))
		}
		for i, line := range lines[1:] {
			fields := strings.Split(line, "\t")
			if len(fields) != 3 || fields[0] != set.want[i] || fields[1] != generatorNames[i%6] || fields[2] != "1" {
				t.Fatalf("%s line %d differs from the labels training uses", set.file, i+2)
			}
			if !shapes[fields[1]].MatchString(fields[0]) {
				t.Fatalf("%s line %d: the label does not have generator %s's shape", set.file, i+2, fields[1])
			}
		}
	}
}
