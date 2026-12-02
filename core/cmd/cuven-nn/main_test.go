package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/tinynn"
	"github.com/yujielab/cuven-vpn/core/tinynn/train"
)

func writeModel(t *testing.T) string {
	t.Helper()
	r := 0.0
	n, err := train.New([]int{2, 3, 2}, []tinynn.Activation{tinynn.ReLU, tinynn.Linear}, func() float64 { r += 0.37; return r - float64(int(r)) })
	if err != nil {
		t.Fatal(err)
	}
	var tests []train.Sample
	for i := range 16 {
		tests = append(tests, train.Sample{Dense: []float64{float64(i%4) / 4, float64(i/4) / 4}})
	}
	m, err := n.Export(train.ExportOptions{Site: tinynn.SiteTest, BoxLo: []float64{0, 0}, BoxHi: []float64{1, 1}, Tests: tests})
	if err != nil {
		t.Fatal(err)
	}
	data, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "m.cvnn")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCommands(t *testing.T) {
	path := writeModel(t)
	for cmd, want := range map[string]string{"verify": "ok test", "dump": "layer 1", "prove": "proved: 66049 points", "bench": "ns per inference"} {
		var out, errb bytes.Buffer
		if err := run([]string{cmd, "-site", "test", path}, &out, &errb); err != nil {
			t.Fatalf("%s: %v %s", cmd, err, errb.String())
		}
		if !strings.Contains(out.String(), want) {
			t.Fatalf("%s: %q", cmd, out.String())
		}
	}
	var out, errb bytes.Buffer
	if err := run([]string{"verify", "-site", "throttle", path}, &out, &errb); err == nil {
		t.Fatal("wrong site accepted")
	}
	if err := run([]string{"verify", path}, &out, &errb); err == nil {
		t.Fatal("missing site accepted")
	}
}

func TestRebuild(t *testing.T) {
	path := writeModel(t)
	data, _ := os.ReadFile(path)
	ok := Shipped{Path: filepath.Base(path), Site: tinynn.SiteTest, Rebuild: func() ([]byte, error) { return data, nil }}
	var out bytes.Buffer
	if err := rebuild([]Shipped{ok}, filepath.Dir(path), &out); err != nil || !strings.Contains(out.String(), "1 shipped models") {
		t.Fatalf("%v %s", err, out.String())
	}
	bad := ok
	bad.Rebuild = func() ([]byte, error) { return append([]byte{0}, data...), nil }
	if err := rebuild([]Shipped{bad}, filepath.Dir(path), &out); err == nil {
		t.Fatal("a differing rebuild passed")
	}
	if err := run([]string{"verify", "--rebuild", "-all"}, &out, &out); err != nil {
		t.Fatalf("the shipped list fails: %v", err)
	}
}
