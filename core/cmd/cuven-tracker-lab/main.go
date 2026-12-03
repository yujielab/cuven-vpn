//go:build trackerlab

// Command cuven-tracker-lab is the Cuven Tracker Lab's maintainer tool (DESIGN13 §3.2). Build tag trackerlab.
//
//	go run -tags trackerlab ./cmd/cuven-tracker-lab lint
//	go run -tags trackerlab ./cmd/cuven-tracker-lab verify          # fetches every evidence page; writes the lock
//	go run -tags trackerlab ./cmd/cuven-tracker-lab check URL NAME…  # does a page name these hosts?
//	go run -tags trackerlab ./cmd/cuven-tracker-lab ct ZONE          # CT candidates below a vendor zone
//	go run -tags trackerlab ./cmd/cuven-tracker-lab export DIR       # catalog.json and allow.txt for the shield
//	go run -tags trackerlab ./cmd/cuven-tracker-lab audit-shield [PATH] # verify shield/trackerdata's evidence
//	go run -tags trackerlab ./cmd/cuven-tracker-lab verify-map SHIELD_DIR # lint and verify data/shield-verified.json
//	go run -tags trackerlab ./cmd/cuven-tracker-lab promote SHIELD_DIR ID… # rewrite those services as verified
//
// Paths are relative to core/.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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
	// previousPath is the catalogue as last exported; lint checks append-only ids and churn against it.
	previousPath = "internal/trackerlab/data/catalog.previous.json"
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
	case "audit-shield":
		err = auditShield(os.Args[2:])
	case "verify-map":
		err = verifyMap(os.Args[2:])
	case "promote":
		err = promote(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-tracker-lab:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: cuven-tracker-lab lint | verify | check URL NAME… | ct ZONE | export DIR | audit-shield [PATH] | verify-map SHIELD_DIR | promote SHIELD_DIR ID…")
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

func loadPrevious() (*trackerlab.Catalog, error) {
	data, err := os.ReadFile(previousPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return trackerlab.ParseCatalog(data)
}

func lint() error {
	c, n, err := load()
	if err != nil {
		return err
	}
	previous, err := loadPrevious()
	if err != nil {
		return err
	}
	problems := trackerlab.Lint(c, n, previous)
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
	previous, err := loadPrevious()
	if err != nil {
		return err
	}
	if problems := trackerlab.Lint(c, n, previous); len(problems) > 0 {
		return fmt.Errorf("lint: %s", problems[0])
	}
	catalog, allow, err := trackerlab.Export(c, n)
	if err != nil {
		return err
	}
	// Never shrink what is already there (the shield's data dir): refuse when it holds services or never-block
	// names the Lab lacks.
	existingCatalog, err := readIfExists(filepath.Join(args[0], "catalog.json"))
	if err != nil {
		return err
	}
	existingAllow, err := readIfExists(filepath.Join(args[0], "allow.txt"))
	if err != nil {
		return err
	}
	if problems := trackerlab.ExportConflicts(existingCatalog, existingAllow, c, n); len(problems) > 0 {
		for _, p := range problems {
			fmt.Println(p)
		}
		return fmt.Errorf("export would drop %d entries of %s; add them to the Lab first", len(problems), args[0])
	}
	current, err := os.ReadFile(catalogPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(previousPath, current, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(args[0], "catalog.json"), catalog, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(args[0], "allow.txt"), allow, 0o644)
}

const auditPath = "internal/trackerlab/data/shield-audit.json"

func auditShield(args []string) error {
	path := "shield/trackerdata/data/catalog.json"
	if len(args) == 1 {
		path = args[0]
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sc, err := trackerlab.ParseShieldCatalog(data)
	if err != nil {
		return err
	}
	lab, _, err := load()
	if err != nil {
		return err
	}
	report := trackerlab.NewVerifier().AuditShield(context.Background(), sc, lab)
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(auditPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%d services, %d suffixes: %d suffixes verified, %d services fully verified, %d evidence pages unreachable\n",
		report.Services, report.Suffixes, report.VerifiedSuffixes, report.FullyVerifiedServices, report.UnreachableEvidence)
	return nil
}

const mapPath = "internal/trackerlab/data/shield-verified.json"
const mapLockPath = "internal/trackerlab/data/shield-verified.lock.json"

// readIfExists returns a file's bytes, or nil when it does not exist.
func readIfExists(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// readShield reads the shield's catalog.json and never-block names from its data dir.
func readShield(dir string) ([]byte, *trackerlab.ShieldCatalog, []string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if err != nil {
		return nil, nil, nil, err
	}
	sc, err := trackerlab.ParseShieldCatalog(data)
	if err != nil {
		return nil, nil, nil, err
	}
	allow, err := os.ReadFile(filepath.Join(dir, "allow.txt"))
	if err != nil {
		return nil, nil, nil, err
	}
	return data, sc, trackerlab.ParseAllow(allow), nil
}

func verifyMap(args []string) error {
	if len(args) != 1 {
		usage()
	}
	_, sc, never, err := readShield(args[0])
	if err != nil {
		return err
	}
	data, err := os.ReadFile(mapPath)
	if err != nil {
		return err
	}
	var m trackerlab.ShieldMap
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if problems := trackerlab.LintMap(&m, sc, never); len(problems) > 0 {
		for _, p := range problems {
			fmt.Println(p)
		}
		return fmt.Errorf("%d lint problems", len(problems))
	}
	records, problems := trackerlab.NewVerifier().VerifyMap(context.Background(), &m)
	out, _ := json.MarshalIndent(records, "", "  ")
	if err := os.WriteFile(mapLockPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Println(p)
	}
	names := 0
	for i := range m.Services {
		names += len(m.Services[i].Verified())
	}
	fmt.Printf("%d services, %d verified names, %d pages, %d problems\n", len(m.Services), names, len(records), len(problems))
	if len(problems) > 0 {
		return fmt.Errorf("sources do not verify")
	}
	return nil
}

func promote(args []string) error {
	if len(args) < 2 {
		usage()
	}
	path := filepath.Join(args[0], "catalog.json")
	catalog, sc, never, err := readShield(args[0])
	if err != nil {
		return err
	}
	data, err := os.ReadFile(mapPath)
	if err != nil {
		return err
	}
	var all trackerlab.ShieldMap
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, id := range args[1:] {
		want[id] = true
	}
	batch := trackerlab.ShieldMap{V: 1}
	for _, s := range all.Services {
		if want[fmt.Sprint(s.ID)] {
			batch.Services = append(batch.Services, s)
		}
	}
	if len(batch.Services) != len(want) {
		return fmt.Errorf("%d of %d ids are in the map", len(batch.Services), len(want))
	}
	// The batch must lint against the catalogue it rewrites and its never-block names before anything is written.
	if problems := trackerlab.LintMap(&batch, sc, never); len(problems) > 0 {
		for _, p := range problems {
			fmt.Println(p)
		}
		return fmt.Errorf("%d lint problems", len(problems))
	}
	out, done, err := trackerlab.Promote(catalog, &batch)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return err
	}
	for _, p := range done {
		fmt.Printf("%d %s: verified %s", p.ID, p.Name, strings.Join(p.Names, " "))
		if len(p.Documented) > 0 {
			fmt.Printf("; documented %s", strings.Join(p.Documented, " "))
		}
		fmt.Println()
	}
	return nil
}
