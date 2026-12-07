//go:build fieldlab

package privacy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// TestMeasure runs every configuration at its default and its most verbose log level and writes the measured rows
// to FIELDLAB_OUT/privacy-linux.json. Linux, root, FIELDLAB_BIN, tcpdump. FIELDLAB_ONLY limits the protocols and
// FIELDLAB_IDLE sets the idle window in seconds (default 60: WireGuard's 25 s persistent keepalive restarts on every
// packet, the server's passive keepalive 10 s after data included).
func TestMeasure(t *testing.T) {
	bin, out := os.Getenv("FIELDLAB_BIN"), os.Getenv("FIELDLAB_OUT")
	if bin == "" || out == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_BIN and FIELDLAB_OUT and run as root")
	}
	for _, tool := range []string{"ip", "tcpdump", "curl", "find"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	commit, self := HeadCommit(), executable() // go test built this binary from the checkout as it is now
	configs.ResetExecuted()
	idle := 60 * time.Second
	if s := os.Getenv("FIELDLAB_IDLE"); s != "" {
		v, _ := strconv.Atoi(s)
		idle = time.Duration(v) * time.Second
	}
	site := filepath.Join(t.TempDir(), "site")
	if b, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "../configs/site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, b)
	}
	protocols := configs.All
	if only := os.Getenv("FIELDLAB_ONLY"); only != "" {
		protocols = nil
		for _, p := range strings.Split(only, ",") {
			protocols = append(protocols, configs.Protocol(p))
		}
	}
	var results []*Measured
	for _, p := range protocols {
		if p == configs.Naive {
			if _, err := os.Stat(filepath.Join(bin, "naive")); err != nil {
				t.Logf("naive: no binary; documented rows only")
				continue
			}
		}
		for _, level := range []string{"", "debug"} {
			dir := filepath.Join(out, "runs", string(p)+"-"+map[string]string{"": "default", "debug": "debug"}[level])
			os.RemoveAll(dir)
			os.MkdirAll(dir, 0o755)
			o := Options{Bin: bin, Site: site, Dir: dir, RunDir: "/var/tmp/fieldlab-privacy", LogLevel: level}
			if level == "" {
				o.Idle = idle
			}
			m, err := Measure(p, o)
			if err != nil {
				t.Errorf("%s %s: %v", p, level, err)
				continue
			}
			t.Logf("%s %s: server %+v client %+v files %v hellos %d stable %d/%d idle %d pkts median %d ms",
				p, m.LogLevel, m.ServerLogs, m.ClientLogs, m.FilesWritten, len(m.Hellos), m.StableSame, m.StablePrefix, m.IdlePackets, m.KeepaliveMedianMs)
			results = append(results, m)
		}
	}
	r := &Results{Commit: commit, Binaries: configs.ExecutedHashes(), Rows: results}
	r.Binaries["fieldlab-site"] = FileHash(site)
	r.Binaries["privacy.test (the harness)"] = FileHash(self)
	if err := r.Write(filepath.Join(out, "privacy-linux.json")); err != nil {
		t.Fatal(err)
	}
}
