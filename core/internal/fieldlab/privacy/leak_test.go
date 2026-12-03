//go:build fieldlab

package privacy

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// TestLeaks runs every client's full-device mode through the leak and fail-closed phases and writes
// FIELDLAB_OUT/leaks-linux.json. Linux, root, FIELDLAB_BIN, tcpdump.
func TestLeaks(t *testing.T) {
	bin, out := os.Getenv("FIELDLAB_BIN"), os.Getenv("FIELDLAB_OUT")
	if bin == "" || out == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_BIN and FIELDLAB_OUT and run as root")
	}
	site := filepath.Join(t.TempDir(), "site")
	if b, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "../configs/site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, b)
	}
	protocols := configs.All
	if only := os.Getenv("FIELDLAB_ONLY"); only != "" {
		protocols = nil
		for _, p := range splitComma(only) {
			protocols = append(protocols, configs.Protocol(p))
		}
	}
	var rows []*Leaks
	for _, p := range protocols {
		l, err := MeasureLeaks(p, bin, site, t.TempDir())
		if errors.Is(err, configs.ErrNoFullDevice) {
			rows = append(rows, &Leaks{Protocol: p, Notes: []string{"no full-device mode in the lab build: 依据文档"}})
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		t.Logf("%s: %+v", p, l.Phases)
		rows = append(rows, l)
	}
	data, _ := json.MarshalIndent(rows, "", "  ")
	if err := os.WriteFile(filepath.Join(out, "leaks-linux.json"), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}
