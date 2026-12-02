package modules

import (
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"
)

// PackageFormat identifies a module package; PackageVersion is its format version.
const (
	PackageFormat  = "cuven-module"
	PackageVersion = 1

	maxPackageFiles = 16
	maxCases        = 256
	maxCaseName     = 120 // runes
	maxCaseInput    = 500 // runes
)

// Package is one module version: a JSON container of the manifest, the payload files (base64) and the evaluation
// cases. Its SHA-256 is signed through the index. EncodePackage writes the stable layout; files are sorted by name.
type Package struct {
	Format   string   `json:"format"`
	V        int      `json:"v"`
	Manifest Manifest `json:"manifest"`
	Files    []File   `json:"files"`
	Cases    []Case   `json:"cases"`
}

// Manifest describes a package.
type Manifest struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	Notes   string `json:"notes"`
	// Bounds is the BoundsVersion the package was built for.
	Bounds int `json:"bounds"`
}

// File is one payload file. SHA256 is the lowercase hexadecimal SHA-256 of Data, so a reader can compare a payload
// with its source.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Data   []byte `json:"data"`
}

// Case is one evaluation case. Name and Input are shown to the user; Expect and the kind's own fields say what
// must hold (see the package documentation for each module).
type Case struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Required bool   `json:"required"`
	Expect   string `json:"expect"`
	// Window is a throttle case's assessment window.
	Window *WindowCase `json:"window,omitempty"`
	// Trace is a shaper case's synthetic trace.
	Trace *TraceCase `json:"trace,omitempty"`
}

// WindowCase is the counters of one QUIC assessment window of 10 seconds.
type WindowCase struct {
	Sent     uint64 `json:"sent"`
	Lost     uint64 `json:"lost"`
	Received uint64 `json:"received"`
	Missing  uint64 `json:"missing"`
	SRTTMs   int64  `json:"srttMs"`
	MinRTTMs int64  `json:"minRttMs"`
}

// TraceCase is a synthetic envelope trace for a shaper case: Envelopes envelopes from the seeded generator. Limit
// is the largest relative overhead for "overhead" and the smallest padded share for "padding".
type TraceCase struct {
	Seed      uint64  `json:"seed"`
	Envelopes int     `json:"envelopes"`
	Limit     float64 `json:"limit"`
}

var fileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ParsePackage decodes a package strictly (unknown fields and trailing data are refused) and checks its manifest,
// files and cases against the module's definition. It does not load the payload; Validate does.
func ParsePackage(data []byte) (*Package, error) {
	if len(data) > MaxPackageSize {
		return nil, ErrTooLarge.with("模块包")
	}
	var p Package
	if err := decodeStrict(data, &p); err != nil {
		return nil, ErrFormat.with("模块包")
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Package) check() error {
	if p.Format != PackageFormat || p.V != PackageVersion {
		return ErrFormat.with("模块包版本不受支持")
	}
	m := p.Manifest
	def, ok := definitions[m.ID]
	if !ok {
		return ErrUnknownModule.with(m.ID)
	}
	if m.Version < 1 || m.Version > maxVersion || m.Kind != def.kind ||
		utf8.RuneCountInString(m.Title) > maxTitle || utf8.RuneCountInString(m.Notes) > maxNotes {
		return ErrFormat.with("模块包说明无效")
	}
	if m.Bounds < 1 || m.Bounds > BoundsVersion {
		return ErrIncompatible
	}
	if len(p.Files) > maxPackageFiles || len(p.Files) != len(def.files) {
		return ErrFormat.with("模块包文件不符")
	}
	if !sort.SliceIsSorted(p.Files, func(i, j int) bool { return p.Files[i].Name < p.Files[j].Name }) {
		return ErrFormat.with("模块包文件未排序")
	}
	for i, f := range p.Files {
		if !fileNamePattern.MatchString(f.Name) || (i > 0 && p.Files[i-1].Name == f.Name) || !def.hasFile(f.Name) {
			return ErrFormat.with("模块包文件不符")
		}
		if f.SHA256 != sha256Hex(f.Data) {
			return ErrHash.with(f.Name)
		}
	}
	if len(p.Cases) > maxCases {
		return ErrFormat.with("用例过多")
	}
	for _, c := range p.Cases {
		if err := checkCase(def, c); err != nil {
			return err
		}
	}
	if dup := duplicateCase(p.Cases); dup != "" {
		return ErrFormat.withf("用例「%s」重复", dup)
	}
	return nil
}

func checkCase(def *definition, c Case) error {
	if c.Name == "" || utf8.RuneCountInString(c.Name) > maxCaseName || utf8.RuneCountInString(c.Input) > maxCaseInput {
		return ErrFormat.with("用例名称或输入无效")
	}
	if err := def.checkCase(c); err != nil {
		return ErrFormat.withf("用例「%s」：%v", c.Name, err)
	}
	return nil
}

func duplicateCase(cases []Case) string {
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.Name] {
			return c.Name
		}
		seen[c.Name] = true
	}
	return ""
}

// payload returns the package's files by name.
func (p *Package) payload() map[string][]byte {
	files := make(map[string][]byte, len(p.Files))
	for _, f := range p.Files {
		files[f.Name] = f.Data
	}
	return files
}

// NewPackage builds a package from a manifest, payload files and cases, and checks it.
func NewPackage(m Manifest, files map[string][]byte, cases []Case) (*Package, error) {
	p := &Package{Format: PackageFormat, V: PackageVersion, Manifest: m, Cases: cases}
	if p.Cases == nil {
		p.Cases = []Case{}
	}
	for name, data := range files {
		p.Files = append(p.Files, File{Name: name, SHA256: sha256Hex(data), Data: data})
	}
	sort.Slice(p.Files, func(i, j int) bool { return p.Files[i].Name < p.Files[j].Name })
	if err := p.check(); err != nil {
		return nil, err
	}
	return p, nil
}

// EncodePackage writes p in the stable layout: indented JSON with a final newline. The same package always
// encodes to the same bytes.
func EncodePackage(p *Package) ([]byte, error) {
	data, err := encodeJSON(p)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxPackageSize {
		return nil, ErrTooLarge.with("模块包")
	}
	return data, nil
}

// requiredCount counts the required cases.
func requiredCount(cases []Case) int {
	n := 0
	for _, c := range cases {
		if c.Required {
			n++
		}
	}
	return n
}

// EntryFor returns the index entry of an encoded package published as file.
func EntryFor(data []byte, file string) (IndexEntry, error) {
	p, err := ParsePackage(data)
	if err != nil {
		return IndexEntry{}, err
	}
	m := p.Manifest
	entry := IndexEntry{
		ID: m.ID, Version: m.Version, Title: m.Title, Kind: m.Kind, Notes: m.Notes, File: file,
		Size: int64(len(data)), SHA256: sha256Hex(data), MinCore: CoreVersion,
		Cases: len(p.Cases), RequiredCases: requiredCount(p.Cases),
	}
	if !filePattern.MatchString(file) {
		return IndexEntry{}, fmt.Errorf("package path %q must be packages/<name>", file)
	}
	return entry, nil
}

// ValidatePackage loads a package's payload, checking the module's bounds, and runs the required cases on it: the
// module type's built-in invariant cases and the package's own.
func ValidatePackage(p *Package) error {
	if err := p.check(); err != nil {
		return err
	}
	def := definitions[p.Manifest.ID]
	payload, err := def.load(p.payload())
	if err != nil {
		return err
	}
	v := &version{number: p.Manifest.Version, payload: payload, cases: p.Cases}
	if blocking := failedRequired(def, v, requiredCases(def, v)); len(blocking) > 0 {
		return requiredCaseError(blocking[0])
	}
	return nil
}
