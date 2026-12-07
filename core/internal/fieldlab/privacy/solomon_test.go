//go:build fieldlab && advlab && linux

package privacy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func TestMain(m *testing.M) {
	speed.RunRole() // the "wg" and "solomon" roles re-execute this binary
	os.Exit(m.Run())
}

// TestMeasureSolomon measures Cuven Solomon (HTTPS/3 and TCP carrier) exactly as TestMeasure measures the rivals,
// at the default level (the relay has no other; FIELDLAB_SOLOMON_ONLY picks one row and names the file after it), and writes FIELDLAB_OUT/privacy-solomon-linux.json.
func TestMeasureSolomon(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	if out == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_OUT and run as root")
	}
	for _, tool := range []string{"ip", "tcpdump", "curl", "find"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	idle := 60 * time.Second
	if s := os.Getenv("FIELDLAB_IDLE"); s != "" {
		v, _ := strconv.Atoi(s)
		idle = time.Duration(v) * time.Second
	}
	commit := HeadCommit() // go test built this binary from the checkout as it is now
	tmp := t.TempDir()
	site := filepath.Join(tmp, "site")
	if b, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "../configs/site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, b)
	}
	relay, err := speed.BuildRelay(tmp)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	r := &Results{Commit: commit, Binaries: map[string]string{
		"cuven-wg-relay": FileHash(relay), "privacy.test (app engine roles)": FileHash(self), "fieldlab-site": FileHash(site)}}
	for _, mode := range []struct {
		carrier string
		domain  bool
	}{{"https3", false}, {"https3", true}, {"tcp", false}, {"tcp", true}} {
		carrier := mode.carrier
		if only := os.Getenv("FIELDLAB_SOLOMON_ONLY"); only != "" && only != string(SolomonProtocol(carrier, mode.domain)) {
			continue
		}
		p := SolomonProtocol(carrier, mode.domain)
		dir := filepath.Join(out, "runs", string(p)+"-default")
		os.RemoveAll(dir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		lab := configs.DefaultLab(dir)
		setup, before, err := SolomonSetup(carrier, mode.domain, relay, lab)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Measure(p, Options{Site: site, Dir: dir, RunDir: "/var/tmp/fieldlab-privacy", Idle: idle, Setup: setup, Before: before})
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		m.Notes = append(m.Notes, setup.Notes...)
		m.EngineOnly = true
		if !mode.domain {
			m.SNIMode = "IP 模式；推荐的 --domain 安装会像其他协议一样明文发送域名（见 --domain 行）"
		}
		t.Logf("%s: server %+v client %+v files %v hellos %d groups %v stable %d/%d idle %d pkts median %d ms",
			p, m.ServerLogs, m.ClientLogs, m.FilesWritten, len(m.Hellos), m.ServerGroups, m.StableSame, m.StablePrefix, m.IdlePackets, m.KeepaliveMedianMs)
		r.Rows = append(r.Rows, m)
	}
	name := "privacy-solomon-linux.json"
	if only := os.Getenv("FIELDLAB_SOLOMON_ONLY"); only != "" {
		name = "privacy-" + only + "-linux.json" // a partial run is never taken for the full Solomon set
	}
	if err := r.Write(filepath.Join(out, name)); err != nil {
		t.Fatal(err)
	}
}
