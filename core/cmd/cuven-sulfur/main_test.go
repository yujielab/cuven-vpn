package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/modules"
	"github.com/yujielab/cuven-vpn/core/wg"
)

var coreRoot = filepath.Join("..", "..")

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// heads writes the built-in heads in their trainers' layout, with the U3 candidate as the throttle classifier.
func heads(t *testing.T) (names, throttle string) {
	t.Helper()
	dir := t.TempDir()
	names, throttle = filepath.Join(dir, "names"), filepath.Join(dir, "throttle")
	for _, d := range []string{names, throttle} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(t, filepath.Join(coreRoot, "exempt", "clean", "dga", "model.bin"), filepath.Join(names, "model.bin"))
	for _, file := range clean.ReferenceFiles {
		copyFile(t, filepath.Join(coreRoot, "exempt", "clean", "data", file), filepath.Join(names, file))
	}
	params, err := modules.EncodeThrottleParams(wg.DefaultThrottleParams())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(throttle, "params.json"), params, 0o644); err != nil {
		t.Fatal(err)
	}
	copyFile(t, filepath.Join(coreRoot, "pathclass", "testdata", "u3-candidate.cvnn"), filepath.Join(throttle, "classifier.cvnn"))
	return names, throttle
}

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

// pack → inspect → verify on the built-in heads, and the refusals.
func TestPackInspectVerify(t *testing.T) {
	names, throttle := heads(t)
	out := filepath.Join(t.TempDir(), "sulfur-2.json")
	cases := filepath.Join(t.TempDir(), "cases.json")
	data, _ := json.Marshal([]modules.Case{
		{Name: "购物网站不标风险", Input: "shop.example.com", Expect: "benign", Required: true, Site: modules.CaseSiteApp},
		{Name: "5% 丢包判为可疑", Input: "丢包 5%", Expect: "suspect", Required: true,
			Window: &modules.WindowCase{Sent: 10000, Lost: 500, Received: 10000, SRTTMs: 40, MinRTTMs: 38}},
	})
	if err := os.WriteFile(cases, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if text, err := runCLI(t, "pack", "-version", "2", "-notes", "测试", "-names", names, "-throttle", throttle, "-cases", cases, "-out", out); err != nil || !strings.Contains(text, "sulfur v2") {
		t.Fatalf("pack: %q, %v", text, err)
	}
	text, err := runCLI(t, "inspect", "-package", out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"names (识别可疑域名, site app, supersedes domain-risk)", "throttle (发现限速, site ext, supersedes throttle)",
		"proof throttle.cvnn", "names-model.bin", "1 package cases"} {
		if !strings.Contains(text, want) {
			t.Errorf("inspect lacks %q:\n%s", want, text)
		}
	}
	if text, err := runCLI(t, "verify", "-package", out); err != nil || !strings.Contains(text, "recall 0.9124") || !strings.Contains(text, "ok") {
		t.Fatalf("verify: %q, %v", text, err)
	}

	// Refusals: a version at the built-in, a missing required file, names.cvnn, and a non-Sulfur package.
	if _, err := runCLI(t, "pack", "-version", "1", "-names", names, "-throttle", throttle, "-out", out); err == nil {
		t.Error("packed v1")
	}
	if err := os.WriteFile(filepath.Join(names, "names.cvnn"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "pack", "-version", "3", "-names", names, "-throttle", throttle, "-out", out); err != nil {
		t.Errorf("a stray names.cvnn in the trainer's directory is not packed: %v", err)
	}
	if err := os.Remove(filepath.Join(throttle, "params.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "pack", "-version", "3", "-names", names, "-throttle", throttle, "-out", out); err == nil {
		t.Error("packed without params.json")
	}
	if _, err := runCLI(t, "verify", "-package", filepath.Join(coreRoot, "..", "modules", "packages", "throttle-1.json")); err == nil {
		t.Error("verified a throttle package as sulfur")
	}
}
