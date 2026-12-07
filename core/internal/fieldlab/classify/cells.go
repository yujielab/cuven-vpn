//go:build advlab

// Package classify runs DESIGN18 §2.2's passive-classifier cells: advlab/classify's battery (CUMUL, bursts, the
// is-VPN flow set and the opening sequence; logistic regression and boosted stumps) per protocol against a browser
// baseline, over the same emulated path (Relay, TCPRelay). Every figure is our own classifier's (Label).
//
// Each cell repeats stratified k-fold cross-validation with Repeats fold splits. Its AUC is the mean of the repeats'
// out-of-fold AUCs; its interval runs from the lowest repeat's bootstrap 2.5 % bound to the highest repeat's 97.5 %
// bound, so fold-assignment variance widens it (a single split's bootstrap alone is too narrow for DESIGN18 §0's
// rule that a lead needs non-overlapping intervals). It is still descriptive, not a coverage-checked confidence
// interval: the bootstrap resamples fixed out-of-fold scores (no retraining, no re-capture), and rows that share a
// baseline are correlated. Each repeat takes the better of the two models on its own out-of-fold scores, the
// adversary's view, which reads above one half under the null; a cell's halves controls measure by how much.
package classify

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	advclassify "github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Label goes on every figure of these cells.
const Label = "我们自己的分类器，不代表审查系统"

// FeatureSets are the battery's feature sets, by name; "all" joins them.
var FeatureSets = map[string]advclassify.Features{
	"cumul":   advclassify.CUMUL,
	"bursts":  advclassify.Bursts,
	"flow":    advclassify.Flow,
	"opening": advclassify.Opening,
	"all":     advclassify.Concat(advclassify.CUMUL, advclassify.Bursts, advclassify.Flow, advclassify.Opening),
}

// Cross-validation settings of every cell.
const (
	Folds    = 5
	Repeats  = 10
	Boot     = 200
	CellSeed = 20261203
)

// Row is one cell: how well our best classifier tells Positive's traces from Negative's with one feature set.
type Row struct {
	Label              string // always the package's Label
	Positive, Negative string
	Features           string
	// Models names the best model of each repeat.
	Models []string
	// AUC is the mean of the repeats' AUCs; Lo and Hi the interval (see the package doc); MinAUC and MaxAUC the
	// spread of the repeats. All four are on the AUC scale. Separability is max(AUC, 1−AUC): an AUC below one half
	// is as separable (flip the classifier).
	AUC, Lo, Hi    float64
	MinAUC, MaxAUC float64
	Separability   float64
	// SepLo and SepHi are the interval on the separability scale (Lo and Hi flipped when AUC is below one half).
	SepLo, SepHi float64
	// NPositive and NNegative count the traces of each class.
	NPositive, NNegative int
	// Method is how the traces were made (workload, path, vantage, versions); Notes what is particular to the row.
	Method, Notes string
}

// String is the row as the lead's table takes it.
func (r Row) String() string {
	return fmt.Sprintf("%s vs %s [%s]: AUC %.3f (%.3f–%.3f; repeats %.3f–%.3f), n %d/%d — %s — %s — %s",
		r.Positive, r.Negative, r.Features, r.AUC, r.Lo, r.Hi, r.MinAUC, r.MaxAUC, r.NPositive, r.NNegative, r.Label,
		r.Notes, r.Method)
}

// Cell runs one feature set on two sets of traces.
func Cell(positive, negative []*trace.Trace, features, method, notes string) (Row, error) {
	f, ok := FeatureSets[features]
	if !ok {
		return Row{}, fmt.Errorf("unknown feature set %q", features)
	}
	if len(positive) < 2*Folds || len(negative) < 2*Folds {
		return Row{}, errors.New("too few traces for the folds")
	}
	samples := advclassify.Samples(f, positive, negative)
	row := Row{Label: Label, Positive: positive[0].Meta.Label, Negative: negative[0].Meta.Label, Features: features,
		Lo: math.Inf(1), Hi: math.Inf(-1), MinAUC: math.Inf(1), MaxAUC: math.Inf(-1),
		NPositive: len(positive), NNegative: len(negative), Method: method, Notes: notes}
	sum := 0.0
	for k := range Repeats {
		model, r, err := advclassify.Best(samples, Folds, Boot, CellSeed+uint64(k))
		if err != nil {
			return Row{}, err
		}
		row.Models = append(row.Models, model)
		sum += r.AUC
		row.Lo, row.Hi = min(row.Lo, r.Lo), max(row.Hi, r.Hi)
		row.MinAUC, row.MaxAUC = min(row.MinAUC, r.AUC), max(row.MaxAUC, r.AUC)
	}
	row.AUC = sum / Repeats
	row.Separability, row.SepLo, row.SepHi = separability(row.AUC, row.Lo, row.Hi)
	if row.MinAUC == 1 || row.MaxAUC == 0 {
		// Every repeat ranked all n/n pairs perfectly: the bootstrap has nothing to resample.
		row.Notes = strings.TrimPrefix(row.Notes+"; ", "; ") + "all n/n ranked perfectly in every repeat: the interval is degenerate"
	}
	return row, nil
}

// separability maps an AUC and its interval to the separability scale: below one half, the flipped classifier's.
func separability(auc, lo, hi float64) (sep, sepLo, sepHi float64) {
	if auc < 0.5 {
		return 1 - auc, 1 - hi, 1 - lo
	}
	return auc, lo, hi
}

// Cells runs every feature set, in name order.
func Cells(positive, negative []*trace.Trace, method, notes string) ([]Row, error) {
	names := make([]string, 0, len(FeatureSets))
	for name := range FeatureSets {
		names = append(names, name)
	}
	slices.Sort(names)
	var rows []Row
	for _, name := range names {
		row, err := Cell(positive, negative, name, method, notes)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// StripTiming returns copies of traces with every record at time zero: the sizes, directions and order stay, and
// every feature set reads sizes only (CUMUL is timing-free; bursts then split on direction alone; the flow and opening
// timings are zero). Labels get a "sizes:" prefix.
func StripTiming(traces []*trace.Trace) []*trace.Trace {
	out := make([]*trace.Trace, len(traces))
	for i, t := range traces {
		c := &trace.Trace{Meta: t.Meta, Records: make([]trace.Record, len(t.Records))}
		c.Meta.Label = "sizes:" + t.Meta.Label
		for k, r := range t.Records {
			r.T = 0
			c.Records[k] = r
		}
		out[i] = c
	}
	return out
}
