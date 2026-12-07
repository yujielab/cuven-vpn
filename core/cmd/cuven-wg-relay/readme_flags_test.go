package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// readmeFlagsPending lists relay flags and installer options that README does not document yet, each with the
// change that documents it. The list may only shrink.
var readmeFlagsPending = map[string]string{
	"-early-data": "hs's REL-1b follow-ups, documented together with app's 快速恢复连接 row",
}

// TestREADMEDocumentsEveryFlag: every relay flag in -h and every option in the installer's usage is named in
// README, so an operator can read what each one does. A new flag or option needs its README text in the same change.
func TestREADMEDocumentsEveryFlag(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	documented := func(name string) bool {
		return bytes.Contains(readme, []byte("`"+name+"`")) || bytes.Contains(readme, []byte("`"+name+" ")) ||
			bytes.Contains(readme, []byte("`"+name+"="))
	}

	var help bytes.Buffer
	if _, err := parseFlags([]string{"-h"}, &help); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("parseFlags(-h): %v, want flag.ErrHelp", err)
	}
	relay := regexp.MustCompile(`(?m)^  (-[a-z0-9-]+)`).FindAllStringSubmatch(help.String(), -1)
	if len(relay) < 50 {
		t.Fatalf("found only %d relay flags in -h; the usage format changed?", len(relay))
	}

	script, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "vps", "cuven-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	installer := regexp.MustCompile(`(?m)^  (--[a-z0-9-]+)`).FindAllStringSubmatch(string(script), -1)
	if len(installer) < 20 {
		t.Fatalf("found only %d installer options in its usage; the usage format changed?", len(installer))
	}

	seen := map[string]bool{}
	for _, m := range append(relay, installer...) {
		name := m[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		_, pending := readmeFlagsPending[name]
		switch {
		case pending && documented(name):
			t.Errorf("%s is documented now: remove it from readmeFlagsPending", name)
		case !pending && !documented(name):
			t.Errorf("README does not document %s (write it in README, in `backticks`)", name)
		}
	}
	for name := range readmeFlagsPending {
		if !seen[name] && !strings.HasPrefix(name, "--") {
			t.Errorf("readmeFlagsPending lists %s, which the relay no longer has", name)
		}
	}
}
