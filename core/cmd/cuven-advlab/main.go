//go:build advlab

// Command cuven-advlab drives the Adversary Lab (DESIGN15 WP0; build with -tags advlab). Every figure it prints is
// 「我们自己的分类器，不代表审查系统」.
//
//	cuven-advlab baseline [-out FILE]               compute the container baseline scorecard
//	cuven-advlab check -baseline FILE               recompute it and fail on a regression
//	cuven-advlab synth -model M -n N -seed S -out DIR   write synthetic traces
//	cuven-advlab pcap -port P -name NAME -in CAPTURE -out TRACE   reduce a lab capture to a trace
//	cuven-advlab classify -pos DIR -neg DIR         cross-validated AUC of the battery between two trace sets
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/yujielab/cuven-vpn/core/internal/advlab"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/capture"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/scorecard"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-advlab:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: cuven-advlab baseline|check|synth|pcap|classify [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "baseline":
		path := fs.String("out", "", "file for the card (default standard output)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		card, err := advlab.Baseline()
		if err != nil {
			return err
		}
		w := out
		if *path != "" {
			f, err := os.Create(*path)
			if err != nil {
				return err
			}
			defer f.Close()
			w = f
		}
		return scorecard.Write(w, card)
	case "check":
		path := fs.String("baseline", "", "the committed baseline card")
		if err := fs.Parse(args[1:]); err != nil || *path == "" {
			return errors.New("check needs -baseline")
		}
		f, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer f.Close()
		base, err := scorecard.Read(f)
		if err != nil {
			return err
		}
		card, err := advlab.Baseline()
		if err != nil {
			return err
		}
		problems := scorecard.Compare(base, card)
		for _, p := range problems {
			fmt.Fprintln(out, "REGRESSION", p)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%d scorecard problem(s)", len(problems))
		}
		fmt.Fprintf(out, "%d rows, no regression (%s)\n", len(card.Rows), scorecard.LabLabel)
		return nil
	case "synth":
		model := fs.String("model", classify.SynthBrowse, "synthetic model")
		n := fs.Int("n", 10, "number of traces")
		seed := fs.Uint64("seed", 1, "seed")
		dir := fs.String("out", "", "output directory")
		if err := fs.Parse(args[1:]); err != nil || *dir == "" {
			return errors.New("synth needs -out")
		}
		if err := os.MkdirAll(*dir, 0o755); err != nil {
			return err
		}
		for i, t := range classify.Synthesize(*model, *n, *seed) {
			if err := writeTrace(filepath.Join(*dir, fmt.Sprintf("%04d.jsonl", i)), t); err != nil {
				return err
			}
		}
		return nil
	case "pcap":
		port := fs.Uint("port", 443, "the server port whose flows are kept")
		name := fs.String("name", "", "trace name")
		label := fs.String("label", "", "trace label")
		in := fs.String("in", "", "classic pcap capture of a scripted lab visit")
		outPath := fs.String("out", "", "trace file")
		if err := fs.Parse(args[1:]); err != nil || *in == "" || *outPath == "" || *name == "" || *port > 65535 {
			return errors.New("pcap needs -in, -out and -name")
		}
		f, err := os.Open(*in)
		if err != nil {
			return err
		}
		defer f.Close()
		t, err := capture.ReadPcap(f, uint16(*port), trace.Meta{Name: *name, Label: *label, Source: trace.SourceLab})
		if err != nil {
			return err
		}
		return writeTrace(*outPath, t)
	case "classify":
		pos := fs.String("pos", "", "directory of positive traces")
		neg := fs.String("neg", "", "directory of negative traces")
		if err := fs.Parse(args[1:]); err != nil || *pos == "" || *neg == "" {
			return errors.New("classify needs -pos and -neg")
		}
		p, err := readDir(*pos)
		if err != nil {
			return err
		}
		q, err := readDir(*neg)
		if err != nil {
			return err
		}
		features := classify.Concat(classify.CUMUL, classify.Bursts, classify.Flow, classify.Opening)
		name, r, err := classify.Best(classify.Samples(features, p, q), 5, 1000, 1)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "AUC %.4f [%.4f, %.4f] n=%d (best: %s) — %s\n", r.AUC, r.Lo, r.Hi, r.N, name, scorecard.LabLabel)
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func writeTrace(path string, t *trace.Trace) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := trace.Write(f, t); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readDir(dir string) ([]*trace.Trace, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(paths) == 0 {
		return nil, fmt.Errorf("no traces in %s", dir)
	}
	var out []*trace.Trace
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		t, err := trace.Read(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, t)
	}
	return out, nil
}
