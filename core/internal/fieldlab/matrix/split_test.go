//go:build fieldlab && advlab && linux

package matrix

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

var envWord = regexp.MustCompile(`^[A-Z_]+=`)

var finalScript = filepath.Join("..", "..", "..", "..", "scripts", "lab", "final.sh")

// finalSh runs scripts/lab/final.sh with env added and returns its standard output.
func finalSh(t *testing.T, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("bash", append([]string{finalScript}, args...)...)
	cmd.Env = append(append(os.Environ(), "FINAL_ALLOW_MISSING=1", "FINAL_DRY=1"), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("final.sh %v %v: %v", env, args, err)
	}
	return string(out)
}

// dryRun is one matrix.sh call as final.sh's FINAL_DRY=1 prints it: the environment, OUT and the flags.
type dryRun struct {
	env   []string
	out   string
	flags map[string]string
}

func parseDry(t *testing.T, s string) []dryRun {
	t.Helper()
	var runs []dryRun
	for _, block := range strings.Split(s, "--end--\n") {
		if block == "" {
			continue
		}
		args := strings.Split(strings.TrimSuffix(block, "\n"), "\n")
		i := slices.Index(args, "matrix.sh")
		if i < 0 || i+1 >= len(args) {
			t.Fatalf("no matrix.sh call in %q", block)
		}
		r := dryRun{env: args[:i], out: args[i+1], flags: map[string]string{}}
		for j := i + 2; j < len(args); j += 2 {
			if j+1 >= len(args) {
				t.Fatalf("flag %s without a value in %q", args[j], block)
			}
			r.flags[args[j]] = args[j+1]
		}
		runs = append(runs, r)
	}
	return runs
}

// words splits a plan command line as a shell would: spaces, double and single quotes.
func words(s string) []string {
	var out []string
	var cur strings.Builder
	in, quote := false, rune(0)
	for _, c := range s {
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(c)
		case c == '"' || c == '\'':
			quote, in = c, true
		case c == ' ':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(c)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// options is what cuven-matrix makes of a dry run's flags, as far as settings.json goes (cmd/cuven-matrix's defaults).
func (r dryRun) options(t *testing.T) Options {
	n, err1 := strconv.Atoi(r.flags["-n"])
	cpus, err2 := strconv.Atoi(r.flags["-client-cpus"])
	if err1 != nil || err2 != nil {
		t.Fatalf("flags %v", r.flags)
	}
	var rivals []string
	for _, f := range strings.Split(r.flags["-rivals"], ",") {
		if f = strings.TrimSpace(f); f != "" {
			rivals = append(rivals, f)
		}
	}
	if rivals == nil {
		rivals = []string{}
	}
	o := Options{N: n, ClientCPUs: cpus, Solomon: r.flags["-solomon"], Rome: r.flags["-rome"], Rivals: rivals,
		Sender: "cubic", Measure: 20 * time.Second}
	o.defaults()
	o.Outage, o.PageLoads = speed.Outage, speed.PageLoads
	return o
}

// rowSpecs is a dry run's rows, name → spec, as ParseRome and ParseSolomon name them.
func (r dryRun) rowSpecs() map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(r.flags["-rome"], ";") {
		if label, _, ok := strings.Cut(item, "="); ok {
			out[label] = item
		}
	}
	if s := r.flags["-solomon"]; strings.TrimSpace(s) != "none" {
		for _, item := range strings.Split(s, ";") {
			if label, _, ok := strings.Cut(item, "="); ok {
				out["Solomon "+label] = item
			}
		}
	}
	for _, f := range strings.Split(r.flags["-rivals"], ",") {
		if f = strings.TrimSpace(f); f != "" {
			out[f] = f
		}
	}
	return out
}

// plan's (path, row) split runs every own row on every path exactly once, each with the row's spec, flags and
// measurement settings of the one-host run, so its pieces measure what one host would and merge with the rivals'
// saved directories.
func TestPlanSplitMeasuresTheSame(t *testing.T) {
	whole := parseDry(t, finalSh(t, nil, "run", "/tmp/whole"))[0]
	rivalsOnly := parseDry(t, finalSh(t, []string{`FINAL_ROWS= `}, "run", "/tmp/rivals"))[0]
	wholeSpecs := whole.rowSpecs()
	pair := t.TempDir()
	if err := os.WriteFile(filepath.Join(pair, "settings.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct{ hosts, adaptive string }{{"20", ""}, {"45", ""}, {"45", pair}} {
		hosts := v.hosts + " " + v.adaptive
		plan := finalSh(t, []string{"RIVALS= ", "ADAPTIVE_PAIR=" + v.adaptive}, "plan", v.hosts)
		seen := map[string]string{} // path/row → host command
		extras := map[string]bool{}
		for _, line := range strings.Split(plan, "\n") {
			_, cmds, ok := strings.Cut(line, "): ")
			if !strings.HasPrefix(line, "host ") || !ok {
				continue
			}
			for _, c := range strings.Split(cmds, " && ") {
				w := words(c)
				if w[0] != "sudo" {
					t.Fatalf("command %q", c)
				}
				var env []string
				k := 1
				for ; envWord.MatchString(w[k]); k++ {
					env = append(env, w[k])
				}
				if w[k] != "scripts/lab/final.sh" {
					t.Fatalf("command %q", c)
				}
				sub, args := w[k+1], w[k+2:]
				if sub == "standalone" {
					continue
				}
				for _, r := range parseDry(t, finalSh(t, env, append([]string{sub}, args...)...)) {
					o := r.options(t)
					// The measurement settings (settings.json without its row fields) are the one-host run's.
					want, got := currentSettings(whole.options(t)), currentSettings(o)
					want.Solomon, want.Rivals, want.Rome = "", nil, ""
					got.Solomon, got.Rivals, got.Rome = "", nil, ""
					if !slices.Contains([]string{"socks", "extra"}, sub) && v.adaptive == "" && r.flags["-measures"] != whole.flags["-measures"] {
						t.Errorf("%q: measures %s, want %s", c, r.flags["-measures"], whole.flags["-measures"])
					}
					if mustJSON(got) != mustJSON(want) {
						t.Errorf("%q: settings %s, want %s", c, mustJSON(got), mustJSON(want))
					}
					specs := r.rowSpecs()
					if len(specs) != 1 {
						t.Errorf("%q: %d rows %v, want one", c, len(specs), specs)
					}
					for name, spec := range specs {
						if sub == "run" && wholeSpecs[name] != spec {
							t.Errorf("%q: row %s is %q, the one-host run's %q", c, name, spec, wholeSpecs[name])
						}
						if sub == "extra" {
							extras[name] = true
						}
						if v.adaptive != "" && sub == "run" && r.flags["-adaptive-pair"] != pair {
							t.Errorf("%q: adaptive pair %q", c, r.flags["-adaptive-pair"])
						}
						for _, p := range strings.Split(r.flags["-paths"], ",") {
							seen[p+"/"+name] = c
							for _, m := range strings.Split(r.flags["-measures"], ",") {
								if prev, ok := seen[p+"/"+name+"/"+m]; ok {
									t.Errorf("%s on %s, %s in two jobs: %q and %q", name, p, m, prev, c)
								}
								seen[p+"/"+name+"/"+m] = c
							}
						}
					}
				}
			}
		}
		for name := range wholeSpecs {
			if slices.Contains(whole.options(t).Rivals, name) {
				continue
			}
			for _, mp := range speed.MatrixPaths() {
				for _, m := range strings.Split(whole.flags["-measures"], ",") {
					if _, ok := seen[mp.Key+"/"+name+"/"+m]; !ok {
						t.Errorf("plan %s: %s never runs %s on %s", hosts, name, m, mp.Key)
					}
				}
			}
		}
		for _, mp := range speed.MatrixPaths() {
			if _, ok := seen[mp.Key+"/Rome-socks"]; !ok {
				t.Errorf("plan %s: no socks cost row on %s", hosts, mp.Key)
			}
		}
		if len(extras) != 3 {
			t.Errorf("plan %s: restricted rows %v", hosts, extras)
		}
	}
	// The rivals' run (FINAL_ROWS=" ", default RIVALS): the same settings, so its saved directories merge.
	a, b := currentSettings(rivalsOnly.options(t)), currentSettings(whole.options(t))
	a.Solomon, a.Rivals, a.Rome, b.Solomon, b.Rivals, b.Rome = "", nil, "", "", nil, ""
	if mustJSON(a) != mustJSON(b) || len(rivalsOnly.rowSpecs()) != len(DefaultRivals) {
		t.Errorf("rivals' run: %s, %v", mustJSON(a), rivalsOnly.rowSpecs())
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// Merge takes a rivals-only directory and the own rows' (path, row) pieces from several hosts together, pairs the
// rows by seed, orders them Rome, Solomon, rivals, re-applies the cell checks across directories, and refuses a row
// seen in two directories.
func TestMergeRowPieces(t *testing.T) {
	write := func(o Options, key string, rows ...fieldlab.Row) string {
		dir := t.TempDir()
		data, _ := json.MarshalIndent(currentSettings(o), "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		sc := fieldlab.Scorecard{Commit: "c", Cells: []fieldlab.Cell{{Name: "bulk download, " + key, HigherIsBetter: true, Rows: rows}}}
		if err := sc.WriteJSON(filepath.Join(dir, "matrix-"+key+".json")); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	runs := func(void int, vals ...float64) []fieldlab.Run {
		var rs []fieldlab.Run
		for i, v := range vals {
			r := fieldlab.Run{Index: i, Seed: speed.RunSeed(i), Value: v}
			if i < void {
				r.Harness = "void: test"
			}
			rs = append(rs, r)
		}
		return rs
	}
	base := Options{N: 10, ClientCPUs: 2, Sender: "cubic", Measure: 20 * time.Second, Outage: speed.Outage, PageLoads: speed.PageLoads}
	base.defaults()
	ten := []float64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
	rv := base
	rv.Solomon, rv.Rivals = "none", DefaultRivals
	rivals := write(rv, "loss10",
		fieldlab.Row{Key: "tuic-v5", Protocol: "tuic-v5", Runs: runs(0, ten...)},
		fieldlab.Row{Key: "hysteria2-bbr", Protocol: "hysteria2-bbr", Runs: runs(0, ten...)})
	own := func(spec, name string, ref bool, void int) string {
		o := base
		o.Rivals = []string{}
		if strings.HasPrefix(name, "Rome") {
			o.Solomon, o.Rome = "none", spec
		} else {
			o.Solomon = spec
		}
		vals := append([]float64{1, 1, 1, 1, 1, 1}, ten...)
		return write(o, "loss10", fieldlab.Row{Key: name, Protocol: name, Reference: ref, Runs: runs(void, vals[:10+void]...)})
	}
	romeAll := own("Rome-all=carrier:auto,ref:1", "Rome-all", true, 0)
	solomon := own("all=obf:1", "Solomon all", false, 6) // six void runs to the rivals' none
	out := t.TempDir()
	if err := Merge([]string{solomon, rivals, romeAll}, out, nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(out, "matrix-loss10.json"))
	var sc fieldlab.Scorecard
	if err := json.Unmarshal(data, &sc); err != nil {
		t.Fatal(err)
	}
	c := sc.Cells[0]
	if len(c.Rows) != 4 || len(c.Comparisons) != 3 {
		t.Fatalf("rows %d, comparisons %d", len(c.Rows), len(c.Comparisons))
	}
	for _, k := range c.Comparisons {
		if want := map[bool]int{true: 4, false: 10}[k.Other == "Solomon all"]; k.All.Pairs != want { // Solomon all's first six runs void
			t.Errorf("%s vs %s: %d pairs, want %d (paired by seed)", k.Reference, k.Other, k.All.Pairs, want)
		}
	}
	if !strings.Contains(c.Note, speed.NotComparable) || !strings.Contains(c.Note, "Solomon all 6/16") {
		t.Errorf("the void-rate check across directories was not applied: %q", c.Note)
	}
	table, _ := os.ReadFile(filepath.Join(out, "MATRIX.md"))
	if i, j := strings.Index(string(table), "Rome-all"), strings.Index(string(table), "tuic-v5"); i < 0 || j < 0 || i > j {
		t.Errorf("Rome-all should come before the rivals in MATRIX.md")
	}
	// The same row in two directories is refused.
	if err := Merge([]string{rivals, romeAll, own("Rome-all=carrier:auto,ref:1", "Rome-all", true, 0)}, t.TempDir(), nil); err == nil {
		t.Error("a row in two directories merged")
	}
}
