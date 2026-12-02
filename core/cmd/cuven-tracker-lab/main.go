//go:build trackerlab

// Command cuven-tracker-lab is the Cuven Tracker Lab's maintainer tool (DESIGN13 §3.2). Build tag trackerlab.
//
//	go run -tags trackerlab ./cmd/cuven-tracker-lab lint
//	go run -tags trackerlab ./cmd/cuven-tracker-lab verify          # fetches every evidence page; writes the lock
//	go run -tags trackerlab ./cmd/cuven-tracker-lab check URL NAME…  # does a page name these hosts?
//	go run -tags trackerlab ./cmd/cuven-tracker-lab ct ZONE          # CT candidates below a vendor zone
//	go run -tags trackerlab ./cmd/cuven-tracker-lab export DIR       # catalog.json and allow.txt for the shield
//
// Paths are relative to core/.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/trackerlab"
)

const (
	catalogPath = "internal/trackerlab/data/catalog.json"
	neverPath   = "internal/trackerlab/data/never.json"
	lockPath    = "internal/trackerlab/data/evidence.lock.json"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "lint":
		err = lint()
	case "verify":
		err = verify()
	case "check":
		err = check(os.Args[2:])
	case "ct":
		err = ct(os.Args[2:])
	case "export":
		err = export(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-tracker-lab:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: cuven-tracker-lab lint | verify | check URL NAME… | ct ZONE | export DIR")
	os.Exit(2)
}

func load() (*trackerlab.Catalog, *trackerlab.NeverList, error) {
	data, err := os.ReadFile(catalogPath)
	if err != nil {
		return nil, nil, err
	}
	c, err := trackerlab.ParseCatalog(data)
	if err != nil {
		return nil, nil, err
	}
	data, err = os.ReadFile(neverPath)
	if err != nil {
		return nil, nil, err
	}
	n, err := trackerlab.ParseNever(data)
	return c, n, err
}

func lint() error {
	c, n, err := load()
	if err != nil {
		return err
	}
	problems := trackerlab.Lint(c, n, nil)
	for _, p := range problems {
		fmt.Println(p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d problems", len(problems))
	}
	suffixes := 0
	for _, s := range c.Services {
		suffixes += len(s.Suffixes)
	}
	fmt.Printf("ok: %d services, %d suffixes, %d never-block names\n", len(c.Services), suffixes, len(n.Entries))
	return nil
}

func verify() error {
	c, n, err := load()
	if err != nil {
		return err
	}
	records, problems := trackerlab.NewVerifier().VerifyCatalog(context.Background(), c, n)
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(lockPath, append(data, '\n'), 0o644); err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Println(p)
	}
	fmt.Printf("%d pages, %d problems\n", len(records), len(problems))
	if len(problems) > 0 {
		return fmt.Errorf("evidence does not verify")
	}
	return nil
}

func check(args []string) error {
	if len(args) < 2 {
		usage()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rec := trackerlab.NewVerifier().Verify(ctx, args[0], args[1:])
	if rec.Error != "" {
		return fmt.Errorf("%s", rec.Error)
	}
	for name, q := range rec.Found {
		fmt.Printf("found %s: %s\n", name, q)
	}
	if len(rec.Missing) > 0 {
		return fmt.Errorf("missing: %s", strings.Join(rec.Missing, " "))
	}
	return nil
}

func ct(args []string) error {
	if len(args) != 1 {
		usage()
	}
	names, err := trackerlab.MineCT(context.Background(), nil, args[0])
	if err != nil {
		return err
	}
	for _, n := range names {
		fmt.Println(n)
	}
	return nil
}

func export(args []string) error {
	if len(args) != 1 {
		usage()
	}
	c, n, err := load()
	if err != nil {
		return err
	}
	if problems := trackerlab.Lint(c, n, nil); len(problems) > 0 {
		return fmt.Errorf("lint: %s", problems[0])
	}
	catalog, allow, err := trackerlab.Export(c, n)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(args[0], "catalog.json"), catalog, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[0], "allow.txt"), allow, 0o644)
}
