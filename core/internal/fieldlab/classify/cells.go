//go:build advlab

// Package classify runs DESIGN18 §2.2's passive-classifier cells: advlab/classify's battery (CUMUL, bursts, the
// is-VPN flow set and the opening sequence; logistic regression and boosted stumps, k-fold cross-validation, a
// bootstrap 95 % interval on the out-of-fold AUC) per protocol against a browser baseline. Traces come from the field
// lab: competitors from the fieldlab runner, Solomon from its own stack, the baseline from Chromium, all through the
// same emulated path (Relay). Every figure is our own classifier's (Label).
package classify

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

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
	Boot     = 1000
	CellSeed = 20261203
)

// Row is one cell: how well our best classifier tells Positive's traces from Negative's with one feature set.
type Row struct {
	Positive, Negative string
	Features           string
	// Model is the battery's best model on this cell (the adversary's view: slightly optimistic, see
	// advclassify.Best).
	Model       string
	AUC, Lo, Hi float64
	// NPositive and NNegative count the traces of each class.
	NPositive, NNegative int
	Notes                string
}

// String is the row as the lead's table takes it.
func (r Row) String() string {
	s := fmt.Sprintf("%s vs %s [%s, %s]: AUC %.3f (95%% %.3f–%.3f), n %d/%d — %s", r.Positive, r.Negative, r.Features,
		r.Model, r.AUC, r.Lo, r.Hi, r.NPositive, r.NNegative, Label)
	if r.Notes != "" {
		s += " — " + r.Notes
	}
	return s
}

// Cell runs one feature set on two sets of traces.
func Cell(positive, negative []*trace.Trace, features string, notes string) (Row, error) {
	f, ok := FeatureSets[features]
	if !ok {
		return Row{}, fmt.Errorf("unknown feature set %q", features)
	}
	if len(positive) < 2*Folds || len(negative) < 2*Folds {
		return Row{}, errors.New("too few traces for the folds")
	}
	model, r, err := advclassify.Best(advclassify.Samples(f, positive, negative), Folds, Boot, CellSeed)
	if err != nil {
		return Row{}, err
	}
	return Row{Positive: positive[0].Meta.Label, Negative: negative[0].Meta.Label, Features: features, Model: model,
		AUC: r.AUC, Lo: r.Lo, Hi: r.Hi, NPositive: len(positive), NNegative: len(negative), Notes: notes}, nil
}

// Cells runs every feature set, in name order.
func Cells(positive, negative []*trace.Trace, notes string) ([]Row, error) {
	names := make([]string, 0, len(FeatureSets))
	for name := range FeatureSets {
		names = append(names, name)
	}
	slices.Sort(names)
	var rows []Row
	for _, name := range names {
		row, err := Cell(positive, negative, name, notes)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// Coalesce models DESIGN15-I2b's coalesced opening from an uncoalesced capture of the HTTPS/3 carrier: the datagram
// that carried the WireGuard handshake initiation (sent at initiation on the trace's clock) moves into the request
// flight, one round trip (rtt) earlier, and everything recorded from it on moves with it; what came before (the QUIC
// handshake, the request flight, the relay's response and its acknowledgements) stays. The bytes are the real
// capture's; only times change. The record taken as the initiation is the client's datagram closest to initiation,
// within tolerance.
func Coalesce(t *trace.Trace, initiation, rtt, tolerance time.Duration, label string) (*trace.Trace, error) {
	at := -1
	for i, r := range t.Records {
		if r.Dir != trace.Up {
			continue
		}
		if d := absDuration(r.T - initiation); d <= tolerance && (at < 0 || d < absDuration(t.Records[at].T-initiation)) {
			at = i
		}
	}
	if at < 0 {
		return nil, fmt.Errorf("%s: no client datagram within %v of the initiation at %v", t.Meta.Name, tolerance, initiation)
	}
	from := t.Records[at].T
	shift := min(rtt, from) // never before the trace's start
	out := make([]trace.Record, len(t.Records))
	for i, r := range t.Records {
		out[i] = r
		if r.T >= from {
			out[i].T -= shift
		}
	}
	meta := t.Meta
	meta.Label = label
	meta.Name = label + meta.Name[strings.IndexByte(meta.Name, '/'):]
	meta.Notes = "modelled from a real uncoalesced capture: the initiation's datagram and what follows one RTT earlier"
	return &trace.Trace{Meta: meta, Records: trace.Normalize(out)}, nil
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
