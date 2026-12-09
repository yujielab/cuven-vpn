// Command cuven-sulfur packs, inspects and verifies Cuven Sulfur packages: one signed module ("sulfur") that carries
// the names head (the domain-risk model, an integer logistic regression, and its lists) and the throttle head (the
// throttle thresholds and the shadow-only tinynn classifier). Training stays in each head's own trainer
// (cuven-exempt-train for names, cuven-throttle-train for throttle); this tool only puts their outputs together and
// checks them. Signing and publishing use cuven-module (index, sign, verify). It never runs as part of the app. See
// docs/research/cuven-sulfur.md.
//
//	cuven-sulfur pack    -version N [-notes TEXT] -names DIR -throttle DIR [-cases FILE] -out FILE
//	cuven-sulfur inspect -package FILE
//	cuven-sulfur verify  -package FILE
//
// -names DIR holds the names trainer's files: model.bin, confusables.txt, dynamic.txt, system.txt, trackers.txt and
// wellknown.txt. -throttle DIR holds params.json and, optionally, rule.json, plan.json and classifier.cvnn. -cases is
// a JSON array of evaluation cases: a window case goes to the throttle head, a bare domain to the names head (site
// "app"). pack checks every head's cap, re-runs the proofs, loads every head and runs every required case before it
// writes anything.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/modules"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-sulfur:", err)
		os.Exit(1)
	}
}

const usage = "usage: cuven-sulfur pack|inspect|verify [flags] (see docs/research/cuven-sulfur.md)"

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command, args := args[0], args[1:]
	switch command {
	case "pack":
		return pack(args, stdout)
	case "inspect":
		return inspect(args, stdout)
	case "verify":
		return verify(args, stdout)
	default:
		return errors.New(usage)
	}
}

func newFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet("cuven-sulfur "+name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

// headFiles reads a head's files from dir by the names its trainer writes and returns them under their package
// names. A required file must be there; an optional one is read when present.
func headFiles(head modules.SulfurHead, dir string, into map[string][]byte) error {
	for name, legacy := range head.Files {
		data, err := os.ReadFile(filepath.Join(dir, legacy))
		switch {
		case err == nil:
			into[name] = data
		case errors.Is(err, os.ErrNotExist) && !slices.Contains(head.Required, name):
		default:
			return fmt.Errorf("%s head: %w", head.ID, err)
		}
	}
	return nil
}

func pack(args []string, stdout io.Writer) error {
	flags := newFlags("pack")
	version := flags.Int64("version", 0, "Sulfur version (above 1)")
	notes := flags.String("notes", "", "notes shown in the app")
	dirs := map[string]*string{}
	for _, h := range modules.SulfurHeads() {
		dirs[h.ID] = flags.String(h.ID, "", "directory of the "+h.ID+" head's files")
	}
	casesPath := flags.String("cases", "", "evaluation cases (JSON array)")
	out := flags.String("out", "", "package file to write")
	if err := flags.Parse(args); err != nil || *version < 2 || *out == "" || flags.NArg() != 0 {
		return errors.New("usage: cuven-sulfur pack -version N [-notes TEXT] -names DIR -throttle DIR [-cases FILE] -out FILE")
	}
	files := map[string][]byte{}
	for _, h := range modules.SulfurHeads() {
		if *dirs[h.ID] == "" {
			return fmt.Errorf("-%s is required", h.ID)
		}
		if err := headFiles(h, *dirs[h.ID], files); err != nil {
			return err
		}
	}
	cases := []modules.Case{}
	if *casesPath != "" {
		data, err := os.ReadFile(*casesPath)
		if err != nil {
			return err
		}
		decoder := json.NewDecoder(strings.NewReader(string(data)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&cases); err != nil {
			return fmt.Errorf("%s: %w", *casesPath, err)
		}
	}
	m := modules.Manifest{ID: modules.Sulfur, Version: *version, Title: "Cuven Sulfur", Kind: modules.KindModel, Notes: *notes, Bounds: 2}
	p, err := modules.NewPackage(m, files, cases)
	if err != nil {
		return err
	}
	if err := modules.ValidatePackage(p); err != nil {
		return err
	}
	encoded, err := modules.EncodePackage(p)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, encoded, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "sulfur v%d: %d bytes, %d files, %d cases\n", p.Manifest.Version, len(encoded), len(p.Files), len(p.Cases))
	return nil
}

func readPackage(args []string, name string) (*modules.Package, error) {
	flags := newFlags(name)
	path := flags.String("package", "", "package file")
	if err := flags.Parse(args); err != nil || *path == "" || flags.NArg() != 0 {
		return nil, fmt.Errorf("usage: cuven-sulfur %s -package FILE", name)
	}
	data, err := os.ReadFile(*path)
	if err != nil {
		return nil, err
	}
	p, err := modules.ParsePackage(data)
	if err != nil {
		return nil, err
	}
	if p.Manifest.ID != modules.Sulfur {
		return nil, fmt.Errorf("%s is a %s package, not sulfur", *path, p.Manifest.ID)
	}
	return p, nil
}

// inspect prints each head: its job, site, files with sizes against its cap, its proofs and its cases.
func inspect(args []string, stdout io.Writer) error {
	p, err := readPackage(args, "inspect")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "sulfur v%d (bounds %d): %s\n", p.Manifest.Version, p.Manifest.Bounds, p.Manifest.Notes)
	sizes := map[string]int{}
	for _, f := range p.Files {
		sizes[f.Name] = len(f.Data)
	}
	for _, h := range modules.SulfurHeads() {
		names := make([]string, 0, len(h.Files))
		for name := range h.Files {
			names = append(names, name)
		}
		sort.Strings(names)
		total := 0
		var lines []string
		for _, name := range names {
			if size, ok := sizes[name]; ok {
				total += size
				lines = append(lines, fmt.Sprintf("    %s %d bytes", name, size))
			}
		}
		fmt.Fprintf(stdout, "%s (%s, site %s, supersedes %s): %d of %d KiB\n", h.ID, h.Job, h.Site, h.Legacy, total, h.CapKiB)
		for _, line := range lines {
			fmt.Fprintln(stdout, line)
		}
		for _, proof := range p.Manifest.Proofs {
			if _, ok := h.Files[proof.File]; ok {
				fmt.Fprintf(stdout, "    proof %s: %s (%s)\n", proof.File, proof.Claim, proof.Result)
			}
		}
		n := 0
		for _, c := range p.Cases {
			if modules.SulfurCaseHead(c) == h.ID {
				n++
			}
		}
		fmt.Fprintf(stdout, "    %d package cases\n", n)
	}
	return nil
}

// verify checks a package as the app does before enabling it: structure and caps, proofs re-run, every head loaded
// and every required case passed. It also prints the names head's training evaluation, which the load gates.
func verify(args []string, stdout io.Writer) error {
	p, err := readPackage(args, "verify")
	if err != nil {
		return err
	}
	if err := modules.ValidatePackage(p); err != nil {
		return err
	}
	for _, f := range p.Files {
		if f.Name != "names-model.bin" {
			continue
		}
		model, err := dga.Load(f.Data)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "names: false positives %v, recall %v\n", model.Meta["benignTestFPR"], model.Meta["syntheticRecall"])
	}
	fmt.Fprintf(stdout, "sulfur v%d: ok\n", p.Manifest.Version)
	return nil
}
