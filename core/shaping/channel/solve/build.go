package solve

import (
	"fmt"

	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

// GridLimits are the envelope limits of the built-in tables: the bucket
// edges 1232 and 1360, the codec ceiling 1452, and the HTTPS/3 datagram
// limits between them. A path whose limit is between two grid values uses the
// lower one; below 1232 the policy is default padding.
var GridLimits = []int{1232, 1280, 1300, 1350, 1360, 1400, 1420, 1452}

// Built is one solved and quantized table with its exact evaluation.
type Built struct {
	Solve     Result // the float solve
	Quantized Report // the shipped integer table, evaluated exactly
}

// Table quantizes a solved channel into a runtime table, keeping only rows
// the solve reached.
func Table(c Channel, unit channel.Unit) (channel.Table, error) {
	t := channel.Table{Limit: c.Limit, Unit: unit}
	for _, d := range channel.DrawClasses(c.Limit) {
		row, ok := c.Rows[d]
		if !ok {
			continue
		}
		sizes := make([]int, len(row))
		probs := make([]float64, len(row))
		for i, a := range row {
			sizes[i], probs[i] = a.Size, a.P
		}
		r, err := channel.Quantize(d, sizes, probs)
		if err != nil {
			return channel.Table{}, err
		}
		t.Rows = append(t.Rows, r)
	}
	return t, nil
}

// FromTable is the exact channel of a runtime table, for Evaluate.
func FromTable(t channel.Table) Channel {
	c := Channel{Limit: t.Limit, Rows: map[int][]Atom{}}
	for _, r := range t.Rows {
		row := make([]Atom, len(r.Sizes))
		for i, s := range r.Sizes {
			row[i] = Atom{s, float64(r.Weights[i]) / channel.WeightTotal}
		}
		c.Rows[r.Draw] = row
	}
	return c
}

// BuildFile solves prior at every limit for extra padding (a fraction of mean
// true bytes) and returns the channel file with budget rate betaBP, and each
// table's solve and exact evaluation after quantization.
func BuildFile(prior Prior, limits []int, extra float64, betaBP int, opt Options) (*channel.File, []Built, error) {
	f := &channel.File{BetaBP: betaBP}
	var built []Built
	for _, limit := range limits {
		res, err := SolveForPadding(prior, limit, extra, opt)
		if err != nil {
			return nil, nil, fmt.Errorf("limit %d: %w", limit, err)
		}
		t, err := Table(res.Channel, channel.UnitEnvelope)
		if err != nil {
			return nil, nil, fmt.Errorf("limit %d: %w", limit, err)
		}
		rep, err := Evaluate(prior, FromTable(t))
		if err != nil {
			return nil, nil, fmt.Errorf("limit %d: %w", limit, err)
		}
		f.Tables = append(f.Tables, t)
		built = append(built, Built{Solve: res, Quantized: rep})
	}
	if err := f.Validate(); err != nil {
		return nil, nil, err
	}
	return f, built, nil
}
