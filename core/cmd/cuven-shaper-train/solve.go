package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel/solve"
	"github.com/yujielab/cuven-vpn/core/shaping/train"
)

// solveDefaults are the flags of the built-in tables, which were produced
// from the core directory with:
//
//	go run ./cmd/cuven-shaper-train -solve -out shaping/channel/builtin.cvch
//	go run ./cmd/cuven-shaper-train -solve -dir down -out shaping/channel/builtin_down.cvch
const (
	solvePackets = 120_000
	solveExtra   = 0.05
	solveBetaBP  = 0
)

// runSolve is the -solve mode (DESIGN12-U1): it solves the optimal
// post-processing channel over the default bucket draw on the synthetic lab
// prior (upstream envelopes, cover at every level) for each grid limit, and
// writes the channel file and a report of the exact leakage of the quantized
// tables next to default padding.
func runSolve(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet(tool+" -solve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	seed := flags.Uint64("seed", 1, "seed of the synthetic lab prior")
	packets := flags.Int("packets", solvePackets, "packets in the synthetic workload")
	extra := flags.Float64("extra", solveExtra, "padding added above default padding, as a fraction of unpadded bytes")
	beta := flags.Int("beta-bp", solveBetaBP, "budget rate in basis points of default-draw bytes (1-1200; 0: 1.5 times the solved spend)")
	limits := flags.String("limits", joinInts(solve.GridLimits), "comma-separated envelope limits")
	out := flags.String("out", "", "output channel file, or - for standard output (required)")
	report := flags.String("report", "", "also write the report to this path")
	dir := flags.String("dir", "up", "direction of the prior: up (client tables) or down (relay tables, U6)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	usage := func(message string) error {
		fmt.Fprintln(stderr, tool+":", message)
		return errUsage
	}
	if flags.NArg() != 0 || *out == "" {
		return usage("-solve needs -out and no arguments")
	}
	if *packets < 1000 || *packets > train.MaxTracePackets || *extra < 0 || *extra > 1 || *beta < 0 || *beta > 1200 {
		return usage("-packets, -extra or -beta-bp out of range")
	}
	direction, dirName := cuventransport.ClientToServer, "upstream"
	switch *dir {
	case "up":
	case "down":
		direction, dirName = cuventransport.ServerToClient, "downstream"
	default:
		return usage("-dir must be up or down")
	}
	var grid []int
	for _, field := range strings.Split(*limits, ",") {
		v, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || v < 96 || v > cuventransport.MaxDatagramSize {
			return usage("-limits must list limits between 96 and 1452")
		}
		grid = append(grid, v)
	}
	slices.Sort(grid)
	grid = slices.Compact(grid)

	var prior solve.Prior
	for size, w := range train.LabPrior(*seed, *packets, direction) {
		prior = append(prior, solve.Atom{Size: size, P: w})
	}
	slices.SortFunc(prior, func(a, b solve.Atom) int { return a.Size - b.Size })
	file, built, err := solve.BuildFile(prior, grid, *extra, *beta, solve.Options{})
	if err != nil {
		return err
	}
	data, err := file.Encode()
	if err != nil {
		return err
	}
	var text strings.Builder
	fmt.Fprintf(&text, "cuven-shaper-train -solve: synthetic lab prior (seed %d, %d packets, %s, cover off/balanced/strong), +%.1f points, beta %d bp\n",
		*seed, *packets, dirName, 100**extra, file.BetaBP)
	fmt.Fprintf(&text, "%6s %8s %9s %8s %8s %9s %8s %8s %8s\n", "limit", "H(T)", "H(T|D)", "guessD", "padD%", "H(T|W)", "guessW", "padW%", "gap")
	for i, b := range built {
		r := b.Quantized
		fmt.Fprintf(&text, "%6d %8.3f %9.3f %8.3f %8.1f %9.3f %8.3f %8.1f %8.4f\n",
			grid[i], r.HT, r.HTD(), r.GuessD, 100*r.PadD, r.HTW(), r.GuessW, 100*r.PadW, b.Solve.Gap)
	}
	fmt.Fprintf(&text, "%d bytes; synthetic data only: no claim about real traffic or real classifiers\n", len(data))
	if *out == "-" {
		_, err = stdout.Write(data)
	} else {
		err = os.WriteFile(*out, data, 0o644)
		if err == nil {
			_, err = io.WriteString(stdout, text.String())
		}
	}
	if err == nil && *report != "" {
		err = os.WriteFile(*report, []byte(text.String()), 0o644)
	}
	return err
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ",")
}
