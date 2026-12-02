package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBuiltinChannelIsReproducible regenerates shaping/channel/builtin.cvch
// with the documented command and compares the bytes (about 8 seconds, so
// only with CUVEN_SHAPER_REPRODUCE=1).
func TestBuiltinChannelIsReproducible(t *testing.T) {
	if os.Getenv("CUVEN_SHAPER_REPRODUCE") != "1" {
		t.Skip("set CUVEN_SHAPER_REPRODUCE=1 to regenerate the built-in channel tables")
	}
	for file, dir := range map[string]string{"builtin.cvch": "up", "builtin_down.cvch": "down"} {
		out := filepath.Join(t.TempDir(), file)
		var stdout, stderr bytes.Buffer
		if err := run([]string{"-solve", "-dir", dir, "-out", out}, &stdout, &stderr); err != nil {
			t.Fatalf("%v: %s", err, stderr.String())
		}
		got, _ := os.ReadFile(out)
		want, err := os.ReadFile(filepath.Join("..", "..", "shaping", "channel", file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("the documented command no longer reproduces shaping/channel/%s", file)
		}
		t.Log(stdout.String())
	}
}

func TestSolveFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-solve"},
		{"-solve", "-out", "x", "-beta-bp", "5000"},
		{"-solve", "-out", "x", "-limits", "50"},
		{"-solve", "-out", "x", "extra"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(args, &stdout, &stderr); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	// A small solve runs end to end.
	out := filepath.Join(t.TempDir(), "c.cvch")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-solve", "-packets", "5000", "-limits", "1452", "-out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "1452") {
		t.Fatalf("report: %s", stdout.String())
	}
}
