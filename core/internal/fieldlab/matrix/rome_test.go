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

// scripts/lab/final.sh's rows parse: Rome-held with its held switches, today's Rome, the socks step's lab-client
// row, and "Solomon all" and "Solomon 标准" (a switch list given in the environment, as the lead fills it).
func TestRomeFinalRows(t *testing.T) {
	script := filepath.Join("..", "..", "..", "..", "scripts", "lab", "final.sh")
	cmd := exec.Command("bash", script, "check")
	cmd.Env = append(os.Environ(), "FINAL_ALLOW_MISSING=1", "SOLOMON_ALL_SWITCHES=exp:fast-resume relay:-trm-cc=bbr1 losstol:1 env:CUVEN_X=1",
		"EXTRA_ROWS=高安全-loss|loss1,loss3,loss10|down,up|obf:1,transport:0,hs:1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s check: %v", script, err)
	}
	var spec, solomon string
	var extra bool
	for _, l := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(l, "rome rows: "); ok {
			spec = s
		}
		if s, ok := strings.CutPrefix(l, "solomon rows: "); ok {
			solomon = s
		}
		if s, ok := strings.CutPrefix(l, "restricted row: "); ok {
			// "Solomon LABEL on PATHS × MEASURES: LABEL=KEYS (≈ H h)": the row extra runs.
			_, spec, _ := strings.Cut(s, ": ")
			spec, _, _ = strings.Cut(spec, " (")
			rows, err := ParseSolomon(spec, "")
			if err != nil || len(rows) != 1 || rows[0].Name() != "Solomon 高安全-loss" || !rows[0].(speed.Solomon).Mode.HighSecurity {
				t.Errorf("restricted row %q: %v", spec, err)
			}
			extra = true
		}
	}
	if !extra {
		t.Error("check did not list the restricted row")
	}
	srows, err := ParseSolomon(solomon, "")
	// "Solomon 标准" is dropped by default (every switch is built in, so "Solomon all" is 标准 as shipped).
	if err != nil || len(srows) != 2 || srows[0].Name() != "Solomon all" ||
		srows[1].Name() != "Solomon 智能 all" || !srows[1].(speed.Solomon).Mode.Smart {
		t.Fatalf("solomon rows %q: %v", solomon, err)
	}
	if m := srows[0].(speed.Solomon).Mode; m.ExperimentsSaved != "fast-resume" || !slices.Contains(m.RelayArgs, "-trm-cc=bbr1") ||
		m.LossTolerantCC == nil || !*m.LossTolerantCC || !slices.Equal(m.Env, []string{"CUVEN_X=1"}) || m.Obfuscation != 1 || m.Reference {
		t.Errorf("Solomon all: %+v", m)
	}
	// 智能 now takes fast-resume (SetSolomonMode: 智能 is no longer run as 高安全).
	if m := srows[1].(speed.Solomon).Mode; m.HighSecurity || m.ExperimentsSaved != "fast-resume" || m.Obfuscation != 1 {
		t.Errorf("Solomon 智能 all: %+v", m)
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
	held, today := rows[0].(romelab.Rome), rows[1].(romelab.Rome)
	// Rome-held prices only the HELD switches (R21: nofullpad on the relay, procs=1 on the client). losstol, up-cc
	// and pipeline are built-in protocol defaults now, so they are not on the held list; gc-relay and recover-probe
	// left it too (G3-5, G3-9).
	if held.Name() != "Rome-held" || !held.Reference() ||
		!slices.Contains(held.RelayExp, "nofullpad") || slices.Contains(held.ClientExp, "nofullpad") ||
		!slices.Contains(held.ClientExp, "procs=1") || slices.Contains(held.RelayExp, "procs=1") {
		t.Errorf("Rome-held: %+v", held)
	}
	if today.Name() != "Rome" || today.Reference() || len(today.ClientExp)+len(today.RelayExp) != 0 {
		t.Errorf("Rome: %+v", today)
	}
	if _, err := ParseRome("Rome-socks=impl:lab,carrier:auto", bin, ""); err != nil {
		t.Errorf("socks row: %v", err)
	}
}
