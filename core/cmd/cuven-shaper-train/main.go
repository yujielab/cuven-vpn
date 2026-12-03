// Command cuven-shaper-train trains the experimental neural size policy of
// package shaping to imitate the datagram sizes of a target trace, and
// reports how well simple discriminators separate the target from shaped
// Cuven traffic on held-out data, next to the default bucket padding.
//
// The target is a CSV trace (t_ms,dir,size), a classic libpcap capture
// filtered by the server's UDP port, or the built-in synthetic QUIC-like
// trace. The workload is a CSV of Cuven payload sizes (t_ms,dir,size[,kind])
// or the built-in synthetic WireGuard workload. Training is deterministic for
// a given -seed and inputs.
//
// The shipped shaping/model/default.json was produced from the core
// directory with:
//
//	go run ./cmd/cuven-shaper-train -synthetic-target -seed 1 -out shaping/model/default.json
//
// It imitates a synthetic trace only. Real use requires training on your own
// captures of the traffic you want to resemble, and even then nothing here
// shows that a real censor's classifier is fooled. The model only chooses
// padding lengths; Cuven's encryption never depends on it.
//
// With -solve as its first argument it instead solves the provable size
// channel of DESIGN12-U1 (see solve.go).
//
// The model file records the flags that shape the model, with file paths
// replaced by "<file>", and never stores addresses from a capture.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/yujielab/cuven-vpn/core/shaping/train"
)

const (
	syntheticPackets = 120_000
	tool             = "cuven-shaper-train"

	syntheticDescription = "SYNTHETIC DEMONSTRATION MODEL. Trained by cuven-shaper-train on a built-in, " +
		"synthetic QUIC-like trace, not on real traffic, so it imitates no real application. Real mimicry " +
		"requires training on your own captures. Experimental: effectiveness against real censors is " +
		"unverified. It only chooses padding lengths; Cuven encryption never depends on it."
	customDescription = "Trained by cuven-shaper-train on a user-supplied target trace. Experimental: " +
		"effectiveness against real censors is unverified. It only chooses padding lengths; Cuven " +
		"encryption never depends on it."
)

// pathFlags are redacted from the command recorded in the model, and
// outputFlags, which do not affect the model, are left out of it.
var (
	pathFlags   = map[string]bool{"target-csv": true, "target-pcap": true, "workload-csv": true}
	outputFlags = map[string]bool{"out": true, "report": true, "quiet": true}
)

type options struct {
	targetCSV       string
	targetPCAP      string
	port            int
	synthetic       bool
	targetPackets   int
	workloadCSV     string
	workloadPackets int
	out             string
	report          string
	hidden          string
	quiet           bool
	config          train.Config
	command         string
}

func main() {
	err := run(os.Args[1:], os.Stdout, os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, tool+":", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("usage error")

func parseFlags(args []string, output io.Writer) (*options, error) {
	opts := &options{config: train.DefaultConfig()}
	cfg := &opts.config
	flags := flag.NewFlagSet(tool, flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&opts.targetCSV, "target-csv", "", "target trace CSV (t_ms,dir,size; dir up|down; size = UDP payload)")
	flags.StringVar(&opts.targetPCAP, "target-pcap", "", "target classic libpcap capture (not pcapng)")
	flags.IntVar(&opts.port, "port", 0, "server UDP port for -target-pcap; datagrams to it are up, from it down")
	flags.BoolVar(&opts.synthetic, "synthetic-target", false, "use the built-in synthetic QUIC-like target")
	flags.IntVar(&opts.targetPackets, "target-packets", syntheticPackets, "packets in the synthetic target")
	flags.StringVar(&opts.workloadCSV, "workload-csv", "", "workload CSV of Cuven payload sizes (t_ms,dir,size[,kind]); default synthetic WireGuard")
	flags.IntVar(&opts.workloadPackets, "workload-packets", syntheticPackets, "packets in the synthetic workload")
	flags.StringVar(&opts.out, "out", "", "output model JSON path, or - for standard output (required)")
	flags.StringVar(&opts.report, "report", "", "also write the text report to this path")
	flags.Uint64Var(&cfg.Seed, "seed", cfg.Seed, "random seed; equal seeds and inputs give identical models")
	flags.IntVar(&cfg.Iterations, "iterations", cfg.Iterations, "generator training iterations")
	flags.IntVar(&cfg.Batch, "batch", cfg.Batch, "windows per iteration")
	flags.IntVar(&cfg.Window, "window", cfg.Window, "packets per discriminator window")
	flags.IntVar(&cfg.Bins, "bins", cfg.Bins, "number of size bins")
	flags.StringVar(&opts.hidden, "hidden", "32,32", "comma-separated hidden layer widths")
	flags.Float64Var(&cfg.Lambda, "lambda", cfg.Lambda, "weight of the padding overhead penalty")
	flags.Float64Var(&cfg.Entropy, "entropy", cfg.Entropy, "weight of the entropy bonus")
	flags.Float64Var(&cfg.Rate, "rate", cfg.Rate, "generator learning rate")
	flags.Float64Var(&cfg.HeldOut, "held-out", cfg.HeldOut, "fraction of each trace held out for evaluation")
	flags.IntVar(&cfg.EvalTrainWindows, "eval-train-windows", cfg.EvalTrainWindows, "windows per class to train evaluation discriminators")
	flags.IntVar(&cfg.EvalTestWindows, "eval-test-windows", cfg.EvalTestWindows, "held-out windows per class")
	flags.IntVar(&cfg.EvalEpochs, "eval-epochs", cfg.EvalEpochs, "evaluation discriminator epochs")
	flags.BoolVar(&opts.quiet, "quiet", false, "do not print training progress")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, errUsage
	}
	usage := func(message string) (*options, error) {
		fmt.Fprintln(output, tool+":", message)
		return nil, errUsage
	}
	if flags.NArg() != 0 {
		return usage("unexpected arguments")
	}
	sources := 0
	for _, set := range []bool{opts.targetCSV != "", opts.targetPCAP != "", opts.synthetic} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return usage("give exactly one of -target-csv, -target-pcap and -synthetic-target")
	}
	if opts.targetPCAP != "" && (opts.port < 1 || opts.port > 65535) {
		return usage("-target-pcap needs -port between 1 and 65535")
	}
	if opts.targetPCAP == "" && opts.port != 0 {
		return usage("-port only applies to -target-pcap")
	}
	if opts.out == "" {
		return usage("-out is required")
	}
	if opts.targetPackets < 1000 || opts.targetPackets > train.MaxTracePackets ||
		opts.workloadPackets < 1000 || opts.workloadPackets > train.MaxTracePackets {
		return usage("synthetic packet counts must be between 1000 and " + strconv.Itoa(train.MaxTracePackets))
	}
	cfg.Hidden = nil
	if opts.hidden != "" {
		for _, field := range strings.Split(opts.hidden, ",") {
			width, err := strconv.Atoi(strings.TrimSpace(field))
			if err != nil || width < 1 {
				return usage("-hidden must list positive integers")
			}
			cfg.Hidden = append(cfg.Hidden, width)
		}
	}
	// Record the model-affecting flags without file paths, in name order.
	command := []string{tool}
	flags.Visit(func(f *flag.Flag) {
		if outputFlags[f.Name] {
			return
		}
		value := f.Value.String()
		if pathFlags[f.Name] {
			value = "<file>"
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() && value == "true" {
			command = append(command, "-"+f.Name)
			return
		}
		command = append(command, "-"+f.Name, value)
	})
	opts.command = strings.Join(command, " ")
	return opts, nil
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && (args[0] == "-solve" || args[0] == "--solve") {
		return runSolve(args[1:], stdout, stderr)
	}
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	cfg := opts.config
	cfg.Command = opts.command
	switch {
	case opts.synthetic:
		cfg.Target = train.SyntheticQUICTarget(cfg.Seed, opts.targetPackets)
		cfg.TargetName = fmt.Sprintf("synthetic QUIC-like (seed %d, %d packets)", cfg.Seed, opts.targetPackets)
		cfg.Description = syntheticDescription
	case opts.targetCSV != "":
		cfg.Target, err = readFile(opts.targetCSV, train.ReadTargetCSV)
		cfg.TargetName = "CSV trace"
		cfg.Description = customDescription
	default:
		var stats train.PCAPStats
		cfg.Target, err = readFile(opts.targetPCAP, func(r io.Reader) (train.Trace, error) {
			trace, s, err := train.ReadPCAP(r, uint16(opts.port))
			stats = s
			return trace, err
		})
		cfg.TargetName = fmt.Sprintf("pcap UDP port %d", opts.port)
		cfg.Description = customDescription
		if err == nil {
			fmt.Fprintf(stderr, "pcap: %d records, %d UDP, %d on port %d, %d malformed\n",
				stats.Records, stats.UDP, stats.Matched, opts.port, stats.Malformed)
		}
	}
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}
	if opts.workloadCSV != "" {
		cfg.Workload, err = readFile(opts.workloadCSV, train.ReadWorkloadCSV)
		if err != nil {
			return fmt.Errorf("workload: %w", err)
		}
		cfg.WorkloadName = "CSV workload"
	} else {
		cfg.Workload = train.SyntheticWireGuardWorkload(cfg.Seed, opts.workloadPackets)
		cfg.WorkloadName = fmt.Sprintf("synthetic WireGuard (seed %d, %d packets)", cfg.Seed, opts.workloadPackets)
	}
	if !opts.quiet {
		cfg.Progress = stderr
	}
	result, err := train.Run(cfg)
	if err != nil {
		return err
	}
	reportOut := stdout
	if opts.out == "-" {
		reportOut = stderr
		if err := result.Model.WriteJSON(stdout); err != nil {
			return err
		}
	} else if err := writeAtomically(opts.out, result.Model.WriteJSON); err != nil {
		return err
	}
	if err := result.Report.WriteText(reportOut); err != nil {
		return err
	}
	if opts.report != "" {
		return writeAtomically(opts.report, result.Report.WriteText)
	}
	return nil
}

func readFile(path string, read func(io.Reader) (train.Trace, error)) (train.Trace, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return read(file)
}

// writeAtomically writes through a temporary file in the destination
// directory and renames it into place.
func writeAtomically(path string, write func(io.Writer) error) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if err := write(temporary); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Chmod(0o644); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
