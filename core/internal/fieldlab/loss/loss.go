//go:build fieldlab && advlab && linux

// Package loss is DESIGN19 LOSSY-1's loss cells (§5): bulk goodput through every row over lossy paths, on dns's
// userspace bridge (core/internal/fieldlab/speed), with the pass lines read against Hysteria 2 and TUIC, not
// against ourselves, and the FOCI row: does a row's offered rate fall during an injected loss episode, and does it
// never rise?
//
// Paths: 20 Mbit/s at 80 and 200 ms RTT, with random loss of 1, 3 and 10 % and Gilbert-Elliott bursts, in both
// directions; inner senders Reno, CUBIC and BBR. Rows: Solomon (HTTPS/3, the reference, and the TCP carrier),
// WireGuard, Hysteria 2 (both modes) and TUIC, the last three run by tlab's speedrows. Lab only (build tags fieldlab
// and advlab), as root in session containers, never linked into the app.
package loss

import (
	"fmt"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

const mbit = 1_000_000

// Rate is the cells' line rate.
const Rate = 20 * mbit

// Bursty is the Gilbert-Elliott cell's model: speed's bursty model (good → bad 1 % per packet, bad → good 25 %,
// 50 % loss while bad), about 1.9 % stationary loss in bursts of four.
var Bursty = &emulate.GilbertElliott{PGoodToBad: 0.01, PBadToGood: 0.25, LossBad: 0.5}

// Paths returns LOSSY-1's loss paths (loss in both directions).
func Paths() []speed.Path {
	var out []speed.Path
	for _, rtt := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond} {
		for _, loss := range []float64{0.01, 0.03, 0.10} {
			out = append(out, symmetric(fmt.Sprintf("%g %% loss, %v", 100*loss, rtt), rtt, loss, nil))
		}
		out = append(out, symmetric(fmt.Sprintf("Gilbert-Elliott bursts, %v", rtt), rtt, 0, Bursty))
	}
	return out
}

// CleanPaths are the clean cells LOSSY-1 must not change by more than 1 % (and must add no bytes to).
func CleanPaths() []speed.Path {
	return []speed.Path{
		symmetric("clean, 80ms", 80*time.Millisecond, 0, nil),
		symmetric("clean, 200ms", 200*time.Millisecond, 0, nil),
	}
}

func symmetric(name string, rtt time.Duration, loss float64, ge *emulate.GilbertElliott) speed.Path {
	c := emulate.Config{Delay: rtt / 2, RateBps: Rate, Loss: loss, GE: ge}
	return speed.Path{Name: name, Up: c, Down: c}
}

// Senders are the inner TCP senders of every cell.
var Senders = []string{"reno", "cubic", "bbr"}

// Cells runs the bulk cells: every path × both directions × every inner sender.
func Cells(paths []speed.Path, protocols []speed.Protocol, set speed.Settings, senders []string) []fieldlab.Cell {
	var out []fieldlab.Cell
	for _, path := range paths {
		for _, up := range []bool{false, true} {
			for _, sender := range senders {
				s := set
				s.Sender = sender
				c := speed.BulkCell(path, protocols, up, s)
				c.Name += ", inner " + sender
				out = append(out, c)
			}
		}
	}
	return out
}

// The pass lines' rivals: LOSSY-1 is measured against them, never against Solomon's own rows.
var rivals = []string{"Hysteria 2", "TUIC"}

// isRival reports whether a row is one of the pass lines' rivals (Hysteria 2 in either mode, TUIC).
func isRival(key string) bool {
	for _, r := range rivals {
		if strings.HasPrefix(key, r) {
			return true
		}
	}
	return false
}

// PassLine is one cell's reading of LOSSY-1's goodput pass line: Solomon HTTPS/3 against each rival.
type PassLine struct {
	Cell     string
	Rival    string
	Verdict  string // fieldlab's: lead, tie, loss, or not comparable
	Solomon  float64
	RivalVal float64
}

// PassLines reads the comparisons of finished cells (fieldlab.RunCell made them against the reference row,
// Solomon HTTPS/3) for the rivals only.
func PassLines(cells []fieldlab.Cell) []PassLine {
	var out []PassLine
	for _, c := range cells {
		ref := ""
		for _, r := range c.Rows {
			if r.Reference {
				ref = r.Key
			}
		}
		for _, cmp := range c.Comparisons {
			if cmp.Reference != ref || !isRival(cmp.Other) {
				continue
			}
			out = append(out, PassLine{Cell: c.Name, Rival: cmp.Other, Verdict: string(cmp.Verdict),
				Solomon: median(c, ref), RivalVal: median(c, cmp.Other)})
		}
	}
	return out
}

func median(c fieldlab.Cell, key string) float64 {
	for _, r := range c.Rows {
		if r.Key == key {
			return r.Summary.Median
		}
	}
	return 0
}
