package main

import (
	"bytes"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func frontOf(t *testing.T, site *cuventransport.GeneratedSite) []byte {
	t.Helper()
	b, err := fs.ReadFile(site.FS, "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	return b
}

// TestLoadDecoySiteVersionByte: a fresh seed file is created for generator v2 (a version byte 2 then 32 entropy
// bytes), and a legacy 32-byte seed file is read as v1 without being rewritten, so a deployed site and its page
// dates stay put.
func TestLoadDecoySiteVersionByte(t *testing.T) {
	dir := t.TempDir()

	// Fresh seed: loadDecoySite writes a 33-byte seed whose first byte selects v2.
	newPath := filepath.Join(dir, "seed")
	site, err := loadDecoySite(relayOptions{persona: personaOptions{siteSeed: newPath}})
	if err != nil || site == nil {
		t.Fatalf("new seed: site=%v err=%v", site, err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(readFile(t, newPath)))
	if err != nil {
		t.Fatalf("decode written seed: %v", err)
	}
	if len(raw) != 33 || raw[0] != 2 {
		t.Fatalf("new seed is %d bytes with version %d, want 33 bytes version 2", len(raw), raw[0])
	}
	info, _ := os.Stat(newPath)
	want, err := cuventransport.GenerateDecoySite(raw, info.ModTime())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frontOf(t, site), frontOf(t, want)) {
		t.Error("new-seed site is not the v2 site of the written seed")
	}

	// Legacy seed: a 32-byte file is read as v1 (version byte prepended in memory) and left untouched on disk.
	legacyPath := filepath.Join(dir, "legacy")
	legacy := bytes.Repeat([]byte{7}, 32)
	legacyFile := hex.EncodeToString(legacy) + "\n"
	if err := os.WriteFile(legacyPath, []byte(legacyFile), 0o600); err != nil {
		t.Fatal(err)
	}
	site, err = loadDecoySite(relayOptions{persona: personaOptions{siteSeed: legacyPath}})
	if err != nil || site == nil {
		t.Fatalf("legacy seed: site=%v err=%v", site, err)
	}
	if got := readFile(t, legacyPath); got != legacyFile {
		t.Error("legacy seed file was rewritten")
	}
	info, _ = os.Stat(legacyPath)
	// G1-6: loadDecoySite passes a legacy 32-byte seed to GenerateDecoySite as-is (no prepended version byte), and
	// GenerateDecoySite keys v1 on the whole seed, exactly as before R21.
	wantV1, err := cuventransport.GenerateDecoySite(legacy, info.ModTime())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frontOf(t, site), frontOf(t, wantV1)) {
		t.Error("legacy-seed site is not the v1 site of the stored seed")
	}
	// The legacy (v1) and fresh (v2) sites must differ: a version bump rotates the fleet.
	if bytes.Equal(frontOf(t, site), frontOf(t, want)) {
		t.Error("legacy v1 site equals the fresh v2 site")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}
