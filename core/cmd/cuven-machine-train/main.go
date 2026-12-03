// Command cuven-machine-train runs the adversarial machine search of DESIGN15 I6 (WP-SEARCH, package
// core/cover/search): an in-house NSGA-II over the constants of the cover machines, and writes the final Pareto
// front as machines.cmr files with a JSON report of their scores and the seed.
//
// The Adversary Lab's attackers (is-VPN as a hard constraint, app activity, website fingerprinting, rekey
// cadence) are not available in this build yet, so the only objective is the synthetic bench's overhead. Without
// them the output is a bench exercise, not a candidate: the command refuses to run unless -bench-only says so,
// and every file it writes says so too. Its inputs are synthetic; it reads no captures and no user traffic.
//
//	go run ./cmd/cuven-machine-train -bench-only -seed 1 -out /tmp/machines
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cover/search"
)

type report struct {
	Note        string   `json:"note"`
	Seed        uint64   `json:"seed"`
	Population  int      `json:"population"`
	Generations int      `json:"generations"`
	Machines    []string `json:"machines"`
	Objectives  []string `json:"objectives"`
	Front       []member `json:"front"`
}

type member struct {
	File   string    `json:"file"`
	Scores []float64 `json:"scores"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-machine-train:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("cuven-machine-train", flag.ContinueOnError)
	seed := fs.Uint64("seed", 1, "search seed")
	population := fs.Int("population", 32, "population size")
	generations := fs.Int("generations", 40, "generations")
	spread := fs.Float64("spread", 3, "each constant stays within base/spread … base·spread")
	machines := fs.String("machines", "front-v1,blunt-v1", "comma-separated machines whose constants are searched")
	packets := fs.Int("packets", 5000, "real packets of the bench trace")
	out := fs.String("out", "", "output directory")
	benchOnly := fs.Bool("bench-only", false, "run without the Adversary Lab objectives (output is not a candidate)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*benchOnly {
		return errors.New("the Adversary Lab objectives are not in this build; pass -bench-only for a bench run")
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	cfg := search.Config{
		Machines: strings.Split(*machines, ","), Spread: *spread, Population: *population,
		Generations: *generations, Seed: *seed,
		Objectives: []search.Objective{search.Overhead(*seed, *packets)},
	}
	res, err := search.Run(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	rep := report{
		Note: "bench only: synthetic overhead objective, no Lab attacker; not a cover-machine candidate",
		Seed: *seed, Population: *population, Generations: *generations, Machines: cfg.Machines,
		Objectives: []string{"overhead"},
	}
	for i, c := range res {
		if c.Rank != 0 {
			break
		}
		enc, err := c.Set.Encode()
		if err != nil {
			return err
		}
		name := fmt.Sprintf("front-%02d.machines.cmr", i)
		if err := os.WriteFile(filepath.Join(*out, name), enc, 0o644); err != nil {
			return err
		}
		rep.Front = append(rep.Front, member{File: name, Scores: c.Scores})
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "report.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d machine sets on the front (bench only) in %s\n", len(rep.Front), *out)
	return nil
}
