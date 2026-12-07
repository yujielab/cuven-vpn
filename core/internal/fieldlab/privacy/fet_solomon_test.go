//go:build fieldlab && advlab && linux

package privacy

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// TestFirstPacketsSolomon writes FIELDLAB_OUT/fet-first-packets-solomon.jsonl: Cuven Solomon's first client
// payloads, captured as TestFirstPackets captures the rivals' (one capture per fresh client session), for the
// HTTPS/3 and TCP carriers in IP mode (installer default) and --domain mode (recommended).
func TestFirstPacketsSolomon(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	if out == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_OUT and run as root")
	}
	n := 12
	if v := os.Getenv("FIELDLAB_FET_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	tmp := t.TempDir()
	site := filepath.Join(tmp, "site")
	if b, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "../configs/site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, b)
	}
	relay, err := speed.BuildRelay(tmp)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(out, "fet-first-packets-solomon.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, carrier := range []string{"https3", "tcp"} {
		for _, domain := range []bool{false, true} {
			mode := map[bool]string{false: "ip", true: "domain"}[domain]
			render := func(lab configs.Lab) (*configs.Setup, func(*configs.Net) error, error) {
				return SolomonSetup(carrier, domain, relay, lab)
			}
			rows, err := firstPackets(render, "", site, t.TempDir(), n)
			if err != nil {
				t.Errorf("solomon-%s %s: %v", carrier, mode, err)
				continue
			}
			for _, r := range rows {
				r.Protocol, r.Mode = "solomon-"+carrier, mode
				enc.Encode(r)
			}
			t.Logf("solomon-%s %s: %d connections", carrier, mode, len(rows))
			if len(rows) < n {
				t.Errorf("solomon-%s %s: %d connections, want ≥ %d", carrier, mode, len(rows), n)
			}
		}
	}
}
