//go:build advlab

// Package scorecard is the Adversary Lab's scorecard (DESIGN15 §6.6, DESIGN14 P0 "statistics, pre-registered"):
// every row names its component, metric, direction, threshold and the margin within which a change counts as
// noise. Results are kept per commit; Compare fails a run when a row passes its threshold no more, or is worse
// than the committed baseline by more than its margin. Figures are the lab's own classifiers and emulators.
package scorecard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
)

// Better says which way a metric improves.
type Better string

const (
	Lower  Better = "lower"
	Higher Better = "higher"
)

// Row is one pre-registered metric and its latest value.
type Row struct {
	// ID is unique and stable, such as "classify/oracle/same-halves-auc".
	ID string `json:"id"`
	// Component names the work package or item it gates ("WP-LAB", "D14-P0", "D15-I2", ...).
	Component string `json:"component"`
	// Metric describes what is measured, in words.
	Metric string `json:"metric"`
	Better Better `json:"better"`
	// Threshold is the gate: a Lower row fails above it, a Higher row below it, unless NoGate is set (a figure
	// tracked against the baseline only).
	Threshold float64 `json:"threshold"`
	NoGate    bool    `json:"noGate,omitempty"`
	// Floor, when Floored, is a second gate on the other side: a "known same" AUC must not fall far below 0.5
	// either, or the classifier is dead or inverted.
	Floor   float64 `json:"floor,omitempty"`
	Floored bool    `json:"floored,omitempty"`
	// Margin is the noise allowance against the baseline, pre-registered with the row: Compare uses the
	// baseline's, never the run's own.
	Margin float64 `json:"margin"`
	Value  float64 `json:"value"`
	// Lo and Hi are the value's confidence interval, when it has one.
	Lo   float64 `json:"lo,omitempty"`
	Hi   float64 `json:"hi,omitempty"`
	N    int     `json:"n,omitempty"`
	Seed uint64  `json:"seed,omitempty"`
}

// Card is one run's rows.
type Card struct {
	// Commit is the source revision the run measured, when known.
	Commit string `json:"commit,omitempty"`
	// Label is printed with every figure.
	Label string `json:"label"`
	Rows  []Row  `json:"rows"`
}

// LabLabel is the label every figure carries.
const LabLabel = "我们自己的分类器，不代表审查系统"

// Validate checks unique ids, known directions and finite values.
func (c *Card) Validate() error {
	seen := map[string]bool{}
	for _, r := range c.Rows {
		if r.ID == "" || seen[r.ID] {
			return fmt.Errorf("scorecard: missing or repeated id %q", r.ID)
		}
		seen[r.ID] = true
		if r.Better != Lower && r.Better != Higher {
			return fmt.Errorf("scorecard: row %s has direction %q", r.ID, r.Better)
		}
		if math.IsNaN(r.Value) || math.IsInf(r.Value, 0) || r.Margin < 0 || math.IsNaN(r.Margin) ||
			math.IsNaN(r.Threshold) || math.IsInf(r.Threshold, 0) {
			return fmt.Errorf("scorecard: row %s has value %v, margin %v", r.ID, r.Value, r.Margin)
		}
	}
	return nil
}

// Add appends or replaces a row.
func (c *Card) Add(r Row) {
	if i := slices.IndexFunc(c.Rows, func(o Row) bool { return o.ID == r.ID }); i >= 0 {
		c.Rows[i] = r
		return
	}
	c.Rows = append(c.Rows, r)
}

// Row returns the row with id.
func (c *Card) Row(id string) (Row, bool) {
	i := slices.IndexFunc(c.Rows, func(o Row) bool { return o.ID == id })
	if i < 0 {
		return Row{}, false
	}
	return c.Rows[i], true
}

// Passes reports whether r meets its threshold.
func (r Row) Passes() bool {
	if r.Floored && r.Value < r.Floor {
		return false
	}
	if r.NoGate {
		return true
	}
	if r.Better == Lower {
		return r.Value <= r.Threshold
	}
	return r.Value >= r.Threshold
}

// worseThan reports whether r is worse than base by more than the baseline's margin.
func (r Row) worseThan(base Row) bool {
	margin := base.Margin
	if r.Better == Lower {
		return r.Value > base.Value+margin
	}
	return r.Value < base.Value-margin
}

// Problem is one failure of a run.
type Problem struct {
	ID     string
	Reason string
}

func (p Problem) String() string { return p.ID + ": " + p.Reason }

// Compare checks current against baseline: every baseline row must still exist, pass its threshold and be no
// worse than the baseline beyond its margin; every current row must pass its threshold. Rows only in current are
// new and need only pass.
func Compare(baseline, current *Card) []Problem {
	var problems []Problem
	for _, base := range baseline.Rows {
		row, ok := current.Row(base.ID)
		switch {
		case !ok:
			problems = append(problems, Problem{base.ID, "missing from this run"})
		case row.worseThan(base):
			problems = append(problems, Problem{base.ID, fmt.Sprintf("%.4g is worse than the baseline %.4g beyond the margin %.4g",
				row.Value, base.Value, base.Margin)})
		}
	}
	for _, row := range current.Rows {
		if !row.Passes() {
			problems = append(problems, Problem{row.ID, fmt.Sprintf("%.4g fails the gate (threshold %.4g, floor %.4g, %s is better)",
				row.Value, row.Threshold, row.Floor, row.Better)})
		}
	}
	return problems
}

// Read reads a card; unknown fields are refused.
func Read(r io.Reader) (*Card, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var c Card
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if c.Label != LabLabel {
		return nil, errors.New("scorecard: a card must carry the lab label")
	}
	return &c, c.Validate()
}

// Write writes c with rows sorted by id, so cards diff well.
func Write(w io.Writer, c *Card) error {
	if err := c.Validate(); err != nil {
		return err
	}
	sorted := *c
	sorted.Label = LabLabel
	sorted.Rows = slices.Clone(c.Rows)
	slices.SortFunc(sorted.Rows, func(a, b Row) int { return strings.Compare(a.ID, b.ID) })
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sorted)
}
