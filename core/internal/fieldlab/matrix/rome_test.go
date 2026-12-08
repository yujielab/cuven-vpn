//go:build fieldlab && advlab && linux

package matrix

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// TestParseRome checks the -rome row format without a lab: the binaries only need to exist.
func TestParseRome(t *testing.T) {
	bin := t.TempDir()
	for _, n := range []string{"cuven-rome-relay", "cuven-romecore-labclient"} {
		if err := os.WriteFile(filepath.Join(bin, n), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := ParseRome("Rome=carrier:q,ref:1;B=carrier:t,cc:bbr1,turbo:x2,relay:-rome-resume-grace=5s,relayenv:A=1,env:K=V,client:-dial-first,exp:one,exp:two=3,rexp:r,cexp:c,0rtt:1; C", bin, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("%d rows", len(rows))
	}
	a, b, c := rows[0].(romelab.Rome), rows[1].(romelab.Rome), rows[2].(romelab.Rome)
	if a.Name() != "Rome" || !a.Product || a.Carrier != "q" || !a.Reference() {
		t.Errorf("row A: %+v", a)
	}
	if !b.Product || b.Carrier != "t" || b.RomeCC != "bbr1" || !b.Turbo || b.TurboScale != 2 || b.TurboMbps != 0 || !b.ZeroRTT || b.Reference() ||
		!slices.Equal(b.RelayArgs, []string{"-rome-resume-grace=5s"}) || !slices.Equal(b.RelayEnv, []string{"A=1"}) ||
		!slices.Equal(b.ClientEnv, []string{"K=V"}) || !slices.Equal(b.ClientArgs, []string{"-dial-first"}) ||
		!slices.Equal(b.RelayExp, []string{"one", "two=3", "r"}) || !slices.Equal(b.ClientExp, []string{"one", "two=3", "c"}) {
		t.Errorf("row B: %+v", b)
	}
	for _, want := range []string{"-rome-exp [one,two=3,r]", "CUVEN_ROME_EXP [one,two=3,c]", "-rome-resume-grace=5s", "K=V", "优先 TCP"} {
		if !strings.Contains(b.Config(), want) {
			t.Errorf("row B's Config lacks %q: %s", want, b.Config())
		}
	}
	if c.Name() != "C" || !c.Product || c.Carrier != "" {
		t.Errorf("row C: %+v", c)
	}
	var _ speed.Referencer = a
	var _ speed.Crosser = a
	var _ speed.Versioner = a

	// The lab client needs its own binary; unknown keys and values are refused.
	if rows, err := ParseRome("A=cc:losstol", bin, ""); err != nil || rows[0].(romelab.Rome).RomeCC != "losstol" {
		t.Errorf("cc:losstol: %v", err)
	}
	for _, bad := range []string{"L=impl:lab", "X=carrier:x", "X=cc:cubic", "X=nokey:1", "X=env:novalue", "X=turbo:-1", "=carrier:q"} {
		if _, err := ParseRome(bad, bin, ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "cuven-rome-labclient"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	rows, err = ParseRome("L=impl:lab,turbo:40", bin, "")
	if err != nil {
		t.Fatal(err)
	}
	if l := rows[0].(romelab.Rome); l.Product || !l.Turbo || !l.TurboUp || l.TurboMbps != 40 || !l.ClientBBR || l.Carrier != "auto" {
		t.Errorf("lab row: %+v", l)
	}
}

// scripts/lab/rome-final.sh's rows parse: Rome-all with every switch on its list, today's Rome, and the socks step's
// lab-client row.
func TestRomeFinalRows(t *testing.T) {
	script := filepath.Join("..", "..", "..", "..", "scripts", "lab", "rome-final.sh")
	cmd := exec.Command("bash", script, "check")
	cmd.Env = append(os.Environ(), "ROME_FINAL_ALLOW_MISSING=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s check: %v", script, err)
	}
	var spec string
	for _, l := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(l, "rows: "); ok {
			spec = s
		}
	}
	bin := t.TempDir()
	for _, n := range []string{"cuven-rome-relay", "cuven-romecore-labclient", "cuven-rome-labclient"} {
		if err := os.WriteFile(filepath.Join(bin, n), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := ParseRome(spec, bin, "")
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows %q: %d, %v", spec, len(rows), err)
	}
	all, today := rows[0].(romelab.Rome), rows[1].(romelab.Rome)
	if all.Name() != "Rome-all" || !all.Reference() || all.RomeCC != "losstol" || !slices.Contains(all.ClientExp, "up-cc=losstol") ||
		slices.Contains(all.RelayExp, "up-cc=losstol") || !slices.Contains(all.RelayExp, "nofullpad") || slices.Contains(all.ClientExp, "nofullpad") ||
		!slices.Contains(all.ClientExp, "pipeline") || !slices.Contains(all.RelayExp, "pipeline") {
		t.Errorf("Rome-all: %+v", all)
	}
	if today.Name() != "Rome" || today.Reference() || len(today.ClientExp)+len(today.RelayExp) != 0 {
		t.Errorf("Rome: %+v", today)
	}
	if _, err := ParseRome("Rome-socks=impl:lab,carrier:auto", bin, ""); err != nil {
		t.Errorf("socks row: %v", err)
	}
}
