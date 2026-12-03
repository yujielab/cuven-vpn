package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/modules"
)

var repoRoot = filepath.Join("..", "..", "..")

func runCLI(t *testing.T, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatalf("cuven-module %s: %v", strings.Join(args, " "), err)
	}
	return out.String()
}

// keygen → pack → index → sign → verify, from the repository's module sources.
func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	out := runCLI(t, "keygen", "-out", keys)
	match := regexp.MustCompile(`key id: ([0-9a-f]{16})\npublic key: (\S+)\nprivate key: (\S+)\n`).FindStringSubmatch(out)
	if match == nil {
		t.Fatalf("keygen printed %q", out)
	}
	id, public, keyPath := match[1], match[2], match[3]
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key file %v, %v", info, err)
	}
	if parsed, err := modules.ParsePublicKey(public); err != nil || modules.KeyID(parsed) != id {
		t.Fatalf("public key %q does not have id %s", public, id)
	}
	if dirInfo, _ := os.Stat(keys); dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("key directory mode %v", dirInfo.Mode().Perm())
	}

	published := filepath.Join(dir, "modules")
	packages := filepath.Join(published, "packages")
	if err := os.MkdirAll(packages, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, module := range []string{"shaper", "domain-risk", "exemption-guard", "throttle"} {
		name := module + "-1.json"
		runCLI(t, "pack", "-manifest", filepath.Join(repoRoot, "modules", "src", module, "module.json"), "-out", filepath.Join(packages, name))
		// Packing is deterministic: the committed package is what the source produces.
		built, _ := os.ReadFile(filepath.Join(packages, name))
		committed, err := os.ReadFile(filepath.Join(repoRoot, "modules", "packages", name))
		if err != nil || !bytes.Equal(built, committed) {
			t.Fatalf("%s: the committed package differs from a fresh pack of modules/src (%v)", name, err)
		}
	}
	indexPath := filepath.Join(published, "index.json")
	runCLI(t, "index", "-packages", packages, "-seq", "7", "-issued", "2026-12-02T00:00:00Z", "-days", "30", "-out", indexPath)
	runCLI(t, "sign", "-key", keyPath, "-index", indexPath)
	out = runCLI(t, "verify", "-dir", published, "-pub", public, "-now", "2026-12-03T00:00:00Z")
	if !strings.Contains(out, "index seq 7") || strings.Count(out, ": OK") != 4 {
		t.Fatalf("verify printed %q", out)
	}

	var discard bytes.Buffer
	// The pinned keys do not know the test key.
	if err := run([]string{"verify", "-dir", published, "-now", "2026-12-03T00:00:00Z"}, &discard); err == nil {
		t.Fatal("verify trusted a key that is not pinned")
	}
	// Expired.
	if err := run([]string{"verify", "-dir", published, "-pub", public, "-now", "2027-01-02T00:00:00Z"}, &discard); err == nil {
		t.Fatal("verify accepted an expired index")
	}
	// A changed package.
	throttle := filepath.Join(packages, "throttle-1.json")
	original, _ := os.ReadFile(throttle)
	if err := os.WriteFile(throttle, bytes.Replace(original, []byte(`"version": 1`), []byte(`"version": 1 `), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-dir", published, "-pub", public, "-now", "2026-12-03T00:00:00Z"}, &discard); err == nil {
		t.Fatal("verify accepted a changed package")
	}
	_ = os.WriteFile(throttle, original, 0o644)
	// An unlisted package.
	if err := os.WriteFile(filepath.Join(packages, "extra.json"), original, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "-dir", published, "-pub", public, "-now", "2026-12-03T00:00:00Z"}, &discard); err == nil {
		t.Fatal("verify accepted an unlisted package")
	}
	_ = os.Remove(filepath.Join(packages, "extra.json"))
	// A changed index.
	index, _ := os.ReadFile(indexPath)
	_ = os.WriteFile(indexPath, bytes.Replace(index, []byte(`"seq": 7`), []byte(`"seq": 8`), 1), 0o644)
	if err := run([]string{"verify", "-dir", published, "-pub", public, "-now", "2026-12-03T00:00:00Z"}, &discard); err == nil {
		t.Fatal("verify accepted a changed index")
	}
	// sign refuses a private key that others can read.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"sign", "-key", keyPath, "-index", indexPath}, &discard); err == nil {
		t.Fatal("sign used a world-readable key")
	}
	// keygen never overwrites a key.
	if err := writeNew(keyPath, []byte("x"), 0o600); err == nil {
		t.Fatal("writeNew replaced an existing file")
	}
	// Usage errors.
	for _, args := range [][]string{nil, {"nope"}, {"pack"}, {"index", "-packages", packages}, {"sign"}, {"verify"}, {"keygen"}} {
		if err := run(args, &discard); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

// The repository's published modules verify with the pinned keys.
func TestVerifyPublished(t *testing.T) {
	out := runCLI(t, "verify", "-dir", filepath.Join(repoRoot, "modules"), "-now", "2026-12-02T01:00:00Z")
	if strings.Count(out, ": OK") != 4 {
		t.Fatalf("verify printed %q", out)
	}
}

// pack refuses a manifest whose payload breaks the module's bounds.
func TestPackRefusesOutOfBounds(t *testing.T) {
	dir := t.TempDir()
	params := `{"suspectLoss":0.5,"windowSeconds":10,"dwellSeconds":60,"trialSeconds":15,"trialGain":1.5,` +
		`"verdictBaseSeconds":300,"verdictMaxSeconds":7200,"minPackets":300,"shapedDelayMs":100}`
	manifest := `{"id":"throttle","version":2,"title":"限速检测参数","kind":"params","notes":"","bounds":1,` +
		`"files":{"params.json":"params.json"},"cases":[]}`
	if err := os.WriteFile(filepath.Join(dir, "params.json"), []byte(params), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "module.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{"pack", "-manifest", filepath.Join(dir, "module.json"), "-out", filepath.Join(dir, "p.json")}, &out)
	if err == nil || !strings.Contains(err.Error(), "可疑丢包率") {
		t.Fatalf("pack of out-of-bounds parameters: %v", err)
	}
}
