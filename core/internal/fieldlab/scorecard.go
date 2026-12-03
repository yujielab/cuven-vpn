//go:build fieldlab && advlab

package fieldlab

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Label goes on every figure fieldlab produces (DESIGN18 §0).
const Label = "我们的实验室测量"

// MinRuns is the fewest runs a cell's row needs before it may count as a lead.
const MinRuns = 10

// Summary is a row's runs with a 95 % interval for their mean (Student's t).
type Summary struct {
	N      int       `json:"n"`
	Mean   float64   `json:"mean"`
	SD     float64   `json:"sd"`
	Lo     float64   `json:"lo"`
	Hi     float64   `json:"hi"`
	Values []float64 `json:"values"`
}

// t975 holds the 0.975 quantile of Student's t for 1..30 degrees of freedom.
var t975 = [...]float64{12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160,
	2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042}

// Summarize returns the mean, sample SD and 95 % t interval of values.
func Summarize(values []float64) Summary {
	s := Summary{N: len(values), Values: append([]float64(nil), values...)}
	if s.N == 0 {
		return s
	}
	for _, v := range values {
		s.Mean += v
	}
	s.Mean /= float64(s.N)
	if s.N < 2 {
		s.Lo, s.Hi = s.Mean, s.Mean
		return s
	}
	for _, v := range values {
		s.SD += (v - s.Mean) * (v - s.Mean)
	}
	s.SD = math.Sqrt(s.SD / float64(s.N-1))
	t := 1.96
	if df := s.N - 1; df <= len(t975) {
		t = t975[df-1]
	}
	half := t * s.SD / math.Sqrt(float64(s.N))
	s.Lo, s.Hi = s.Mean-half, s.Mean+half
	return s
}

// Row is one protocol in one mode in a cell.
type Row struct {
	Protocol string  `json:"protocol"`
	Mode     string  `json:"mode"`
	Version  string  `json:"version"`
	Config   string  `json:"config"` // how it is configured, citing its documentation
	Summary  Summary `json:"summary"`
	// NotRun says why the row has no figures (blocked, not built yet).
	NotRun string   `json:"notRun,omitempty"`
	Errors []string `json:"errors,omitempty"`
}

// Cell is one metric on one path.
type Cell struct {
	Name   string `json:"name"`
	Metric string `json:"metric"`
	Unit   string `json:"unit"`
	// HigherIsBetter orders the rows.
	HigherIsBetter bool   `json:"higherIsBetter"`
	Path           string `json:"path"`
	Rows           []Row  `json:"rows"`
}

// Machine identifies where a scorecard was measured.
type Machine struct {
	CPUs      int    `json:"cpus"`
	GoVersion string `json:"go"`
	OS        string `json:"os"`
}

// Scorecard is a run's cells with its provenance.
type Scorecard struct {
	Label   string    `json:"label"`
	Commit  string    `json:"commit"`
	When    time.Time `json:"when"`
	Machine Machine   `json:"machine"`
	Cells   []Cell    `json:"cells"`
	Method  string    `json:"method"`
}

// ThisMachine describes the running machine.
func ThisMachine() Machine {
	return Machine{CPUs: runtime.NumCPU(), GoVersion: runtime.Version(), OS: runtime.GOOS + "/" + runtime.GOARCH}
}

// Lead reports whether row a leads row b: both have at least MinRuns runs and
// their intervals do not overlap in a's favour.
func Lead(a, b Row, higherIsBetter bool) bool {
	if a.NotRun != "" || b.NotRun != "" || a.Summary.N < MinRuns || b.Summary.N < MinRuns {
		return false
	}
	if higherIsBetter {
		return a.Summary.Lo > b.Summary.Hi
	}
	return a.Summary.Hi < b.Summary.Lo
}

// Verdict states how row a compares with row b: "lead", "loss" or "tie" (the
// intervals overlap), or "n/a".
func Verdict(a, b Row, higherIsBetter bool) string {
	switch {
	case a.NotRun != "" || b.NotRun != "" || a.Summary.N < MinRuns || b.Summary.N < MinRuns:
		return "n/a"
	case Lead(a, b, higherIsBetter):
		return "lead"
	case Lead(b, a, higherIsBetter):
		return "loss"
	}
	return "tie"
}

// WriteJSON writes the scorecard.
func (s *Scorecard) WriteJSON(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Markdown renders the scorecard: per cell, the rows by mean with 95 %
// intervals, and Solomon's verdict against each other row.
func (s *Scorecard) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s** · commit `%s` · %s · %d CPUs, %s, %s\n\n", s.Label, s.Commit, s.When.UTC().Format("2006-01-02 15:04 UTC"),
		s.Machine.CPUs, s.Machine.GoVersion, s.Machine.OS)
	if s.Method != "" {
		fmt.Fprintf(&b, "%s\n\n", s.Method)
	}
	for _, c := range s.Cells {
		fmt.Fprintf(&b, "### %s — %s (%s)\n\nPath: %s\n\n", c.Name, c.Metric, c.Unit, c.Path)
		b.WriteString("| Protocol | Mode | Version | n | Mean | 95 % interval | Solomon vs this row |\n|---|---|---|---|---|---|---|\n")
		rows := append([]Row(nil), c.Rows...)
		sort.SliceStable(rows, func(i, j int) bool {
			if rows[i].NotRun != "" || rows[j].NotRun != "" {
				return rows[j].NotRun != "" && rows[i].NotRun == ""
			}
			if c.HigherIsBetter {
				return rows[i].Summary.Mean > rows[j].Summary.Mean
			}
			return rows[i].Summary.Mean < rows[j].Summary.Mean
		})
		var solomon *Row
		for i := range c.Rows {
			if c.Rows[i].Protocol == "Solomon" && solomon == nil {
				solomon = &c.Rows[i]
			}
		}
		for _, r := range rows {
			if r.NotRun != "" {
				fmt.Fprintf(&b, "| %s | %s | %s | 0 | — | — | not run: %s |\n", r.Protocol, r.Mode, r.Version, r.NotRun)
				continue
			}
			v := "—"
			if solomon != nil && r.Protocol != "Solomon" {
				v = Verdict(*solomon, r, c.HigherIsBetter)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %.2f | %.2f – %.2f | %s |\n", r.Protocol, r.Mode, r.Version, r.Summary.N,
				r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, v)
		}
		b.WriteString("\n")
	}
	return b.String()
}
