package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cover"
)

func TestBenchRun(t *testing.T) {
	if err := run([]string{"-out", t.TempDir()}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran without the lab and without -bench-only")
	}
	dir := t.TempDir()
	if err := run([]string{"-bench-only", "-out", dir, "-population", "8", "-generations", "3", "-packets", "1000"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil || len(rep.Front) == 0 || rep.Note == "" {
		t.Fatalf("report %s", data)
	}
	// A trace too short for some candidates to finish still writes the report (no non-finite scores).
	short := t.TempDir()
	if err := run([]string{"-bench-only", "-seed", "2", "-out", short, "-population", "8", "-generations", "2", "-packets", "1"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(short, "report.json")); err != nil {
		t.Fatal(err)
	}
	for _, m := range rep.Front {
		enc, err := os.ReadFile(filepath.Join(dir, m.File))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cover.ParseSet(enc); err != nil {
			t.Fatalf("%s: %v", m.File, err)
		}
	}
}
