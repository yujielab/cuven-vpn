//go:build fieldlab && advlab && linux

// Command cuven-throttle-lab runs the UDP throttle cells (core/internal/fieldlab/speed/throttle.go): Solomon rows
// and the matrix's rivals on a line whose UDP an ISP polices to 1–2 Mbit/s while TCP passes, and the control paths
// of the false-switch gate. One row of one cell at a time, each saved as OUT/<cell>/<row>.json, so a run that was
// cut continues where it stopped; -report joins what is there into one scorecard per cell.
//
//	cuven-throttle-lab -bin DIR -out OUT -cells start1,mid1,start2,mid2 [-n 10] [-solomon ...] [-rivals ...]
//	cuven-throttle-lab -out OUT -report      # OUT/throttle-<cell>.{md,json} and OUT/THROTTLE.md
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/matrix"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

const method = "UDP throttle cells (core/internal/fieldlab/speed/throttle.go). The matrix's bridge (two network namespaces " +
	"joined by TUNs, userspace netem on every packet) at 20 Mbit/s each way and 80 ms; a token-bucket policer (30 KB " +
	"bucket, one bucket per direction) drops UDP above its rate and never touches TCP. It is on before the row's " +
	"client starts (from the start) or 20 s into the download (mid-transfer). One download per run through the row " +
	"(a fresh bridge, origin and session), counted in 500 ms slots; when its connection ends it is redialled. " +
	"Recovery: the time from the onset to the first 3 s window at ≥ 80 % of the line rate (the span when never, " +
	"flagged). Megabytes: downloaded in the 120 s after the onset. Survival: 1 when the first inner TCP connection " +
	"lasted. Moves to TCP: from the Solomon client's carrier log. Control cells run the same job with no policer. " +
	"Rows run one at a time and pair by run index and seed. Intervals are Student-t 95 % over runs."

func main() {
	speed.RunRole()
	var o matrix.Options
	var rivals, cells string
	report := flag.Bool("report", false, "join OUT's saved rows into one scorecard per cell and exit (no lab)")
	flag.StringVar(&o.Bin, "bin", os.Getenv("FIELDLAB_BIN"), "directory of the pinned rival binaries")
	flag.StringVar(&o.Out, "out", "throttle-out", "output directory")
	flag.StringVar(&o.Solomon, "solomon", "标准=obf:1,transport:0,cc:0,ref:1", "Solomon rows (cuven-matrix's format; none: rivals only)")
	flag.StringVar(&rivals, "rivals", "", "rival rows (configs names), comma-separated")
	flag.StringVar(&cells, "cells", "", "cells: start1,mid1,start2,mid2 and the controls ctl-clean,ctl-loss1,ctl-loss3,ctl-bloat,ctl-slow2,ctl-slow2-shallow")
	flag.IntVar(&o.N, "n", 10, "kept runs per row")
	flag.IntVar(&o.MaxRuns, "maxruns", 0, "run cap per row (0: 2n)")
	flag.StringVar(&o.Sender, "sender", "cubic", "inner TCP congestion control")
	flag.StringVar(&o.Relay, "relay", "", "prebuilt cuven-wg-relay (empty: build from this checkout)")
	span := flag.Duration("span", 0, "override the measured span after the onset (default 120 s; shorter is a wiring check)")
	flag.DurationVar(&o.StopAfter, "stop-after", 0, "end cleanly at the first row boundary after this long (exit 3)")
	flag.Parse()
	if *report {
		if err := writeReport(o.Out); err != nil {
			fmt.Fprintln(os.Stderr, "cuven-throttle-lab:", err)
			os.Exit(1)
		}
		return
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "cuven-throttle-lab: needs root (network namespaces and TUN devices)")
		os.Exit(2)
	}
	o.Rivals = []string{}
	for _, f := range strings.Split(rivals, ",") {
		if f = strings.TrimSpace(f); f != "" {
			o.Rivals = append(o.Rivals, f)
		}
	}
	if o.MaxRuns <= 0 {
		o.MaxRuns = 2 * o.N
	}
	rows, missing, err := matrix.Contenders(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-throttle-lab:", err)
		os.Exit(1)
	}
	for _, m := range missing {
		fmt.Fprintln(os.Stderr, "rival not run:", m)
	}
	speed.RetryInPlace(3)
	set := speed.Settings{N: o.N, MaxRuns: o.MaxRuns, Sender: o.Sender}
	began := time.Now()
	specs := append(speed.ThrottleSpecs(), speed.ThrottleControls()...)
	for _, key := range strings.Split(cells, ",") {
		key = strings.TrimSpace(key)
		i := slices.IndexFunc(specs, func(s speed.ThrottleSpec) bool { return s.Key == key })
		if i < 0 {
			fmt.Fprintf(os.Stderr, "cuven-throttle-lab: unknown cell %q\n", key)
			os.Exit(1)
		}
		spec := specs[i]
		if *span > 0 {
			spec.Span = *span
		}
		dir := filepath.Join(o.Out, spec.Key)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "cuven-throttle-lab:", err)
			os.Exit(1)
		}
		for _, row := range rows {
			file := filepath.Join(dir, strings.NewReplacer("/", "_", " ", "_").Replace(row.Name())+".json")
			if _, err := os.Stat(file); err == nil {
				fmt.Fprintf(os.Stderr, "%s | %s: already measured, kept\n", spec.Key, row.Name())
				continue
			}
			if o.StopAfter > 0 && time.Since(began) > o.StopAfter {
				fmt.Fprintf(os.Stderr, "stopping after %v before %s | %s: run the same command to continue\n", o.StopAfter, spec.Key, row.Name())
				os.Exit(3)
			}
			sc := newScorecard(o.N)
			sc.Cells = speed.ThrottleCells(spec, []speed.Protocol{row}, set)
			sc.Machine.EndLoad()
			for _, c := range sc.Cells {
				for _, r := range c.Rows {
					fmt.Fprintf(os.Stderr, "%s | %s | %s: mean %.2f [%.2f, %.2f] n=%d %s\n", spec.Key, c.Metric[:min(len(c.Metric), 28)], r.Protocol, r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.N, r.NotRun)
				}
			}
			if err := sc.WriteJSON(file); err != nil {
				fmt.Fprintln(os.Stderr, "cuven-throttle-lab:", err)
				os.Exit(1)
			}
		}
	}
}

func newScorecard(n int) *fieldlab.Scorecard {
	commit, _ := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: strings.TrimSpace(string(commit)), When: time.Now(),
		Machine: fieldlab.ThisMachine(), Method: method}
	if n < fieldlab.MinRuns {
		sc.Diagnostics = append(sc.Diagnostics, fmt.Sprintf("n=%d < %d: quick run, not for publication", n, fieldlab.MinRuns))
	}
	return sc
}

// writeReport joins OUT/<cell>/<row>.json into OUT/throttle-<cell>.{md,json} and a summary table OUT/THROTTLE.md.
// Rows keep the commit they were measured at in their Version.
func writeReport(out string) error {
	dirs, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	var summary strings.Builder
	summary.WriteString("# UDP throttle cells\n\nMean [95 % interval] (n kept runs). Smoke and quick rows (n < 10) are not results.\n")
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(out, d.Name(), "*.json"))
		sort.Strings(files)
		var joined *fieldlab.Scorecard
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			var sc fieldlab.Scorecard
			if err := json.Unmarshal(data, &sc); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			for i := range sc.Cells {
				for j := range sc.Cells[i].Rows {
					sc.Cells[i].Rows[j].Note = strings.TrimSpace(sc.Cells[i].Rows[j].Note + " measured at " + sc.Commit)
				}
			}
			if joined == nil {
				joined = &sc
				continue
			}
			for _, d := range sc.Diagnostics {
				if !slices.Contains(joined.Diagnostics, d) {
					joined.Diagnostics = append(joined.Diagnostics, d)
				}
			}
			for _, c := range sc.Cells {
				i := slices.IndexFunc(joined.Cells, func(p fieldlab.Cell) bool { return p.Name == c.Name })
				if i < 0 {
					joined.Cells = append(joined.Cells, c)
					continue
				}
				joined.Cells[i].Rows = append(joined.Cells[i].Rows, c.Rows...)
			}
		}
		if joined == nil {
			continue
		}
		for i := range joined.Cells {
			c := &joined.Cells[i]
			// The reference is the first Solomon row marked so; later ones (another commit's 标准) compare as rows.
			seen := false
			for j := range c.Rows {
				if c.Rows[j].Reference && seen {
					c.Rows[j].Reference = false
				}
				seen = seen || c.Rows[j].Reference
			}
			c.Finish()
		}
		if err := os.WriteFile(filepath.Join(out, "throttle-"+d.Name()+".md"), []byte(joined.Markdown()), 0o644); err != nil {
			return err
		}
		if err := joined.WriteJSON(filepath.Join(out, "throttle-"+d.Name()+".json")); err != nil {
			return err
		}
		fmt.Fprintf(&summary, "\n## %s\n\n%s\n\n| row |", d.Name(), joined.Cells[0].Path)
		for _, c := range joined.Cells {
			fmt.Fprintf(&summary, " %s (%s) |", strings.TrimPrefix(strings.SplitN(c.Name, ",", 2)[0], "throttle "), c.Unit)
		}
		summary.WriteString("\n|---|" + strings.Repeat("---|", len(joined.Cells)) + "\n")
		for j, r := range joined.Cells[0].Rows {
			fmt.Fprintf(&summary, "| %s |", r.Protocol)
			for _, c := range joined.Cells {
				if j >= len(c.Rows) || c.Rows[j].NotRun != "" {
					summary.WriteString(" not run |")
					continue
				}
				s := c.Rows[j].Summary
				fmt.Fprintf(&summary, " %.2f [%.2f, %.2f] (n=%d) |", s.Mean, s.Lo, s.Hi, s.N)
			}
			summary.WriteString("\n")
		}
	}
	return os.WriteFile(filepath.Join(out, "THROTTLE.md"), []byte(summary.String()), 0o644)
}
