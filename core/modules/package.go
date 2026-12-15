package modules

import (
	"fmt"
	"regexp"
	"slices"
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
	maxProofResult  = 200 // runes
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
	// Bounds is the BoundsVersion the package was built for. It is per module: a module accepts packages up to its
	// own definition's bounds version (definition.bounds), never above the core's BoundsVersion.
	Bounds int `json:"bounds"`
	// Proofs are the release-time proof digests of the payload's files (BoundsVersion 2). Every proof a module
	// requires of a file it carries must be here, bound to that file's exact bytes; see Proof.
	Proofs []Proof `json:"proofs,omitempty"`
}

// Proof is one release-time proof about one payload file (BoundsVersion 2): the claim checked (for example an
// exhaustive isolation or monotonicity proof by cuven-nn prove), its short result, and Digest, the binding of claim,
// result and the file's exact bytes (ProofDigest). The device recomputes the binding for every proof and, for the
// claims whose check is cheap, re-runs the check and compares the result; heavy claims are vouched for by the signed
// index through the binding alone.
type Proof struct {
	File   string `json:"file"`
	Claim  string `json:"claim"`
	Result string `json:"result"`
	Digest string `json:"digest"`
}

// proofContext separates proof digests from every other hash of the module system.
const proofContext = "Cuven module proof v1"

// ProofDigest returns the digest that binds a proof's claim and result to a payload file's exact bytes: the lowercase
// hexadecimal SHA-256 of the context, the claim, the result and the file's SHA-256, NUL-separated.
func ProofDigest(claim, result string, data []byte) string {
	return sha256Hex([]byte(proofContext + "\x00" + claim + "\x00" + result + "\x00" + sha256Hex(data)))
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
	// Site (BoundsVersion 2, ROADMAP16 decision 29) says where the case runs: CaseSiteBoth (empty also means both)
	// runs in the app at evaluation and activation and again in the tunnel extension at import; CaseSiteApp, a heavy
	// case, runs only in the app, once, at evaluation and activation, and the signed hash binds the bytes it
	// evaluated, so the extension checks signature, hash, structure, proof digests and the cheap cases only.
	Site string `json:"site,omitempty"`
}

// Case sites.
const (
	CaseSiteBoth = "both"
	CaseSiteApp  = "app"
)

// inExtension reports whether the tunnel extension runs the case at import.
func (c Case) inExtension() bool { return c.Site != CaseSiteApp }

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
	if m.Bounds < 1 || m.Bounds > def.maxBounds() {
		return ErrIncompatible
	}
	if m.Bounds < def.minBounds {
		return ErrFormat.withf("%s 需要边界版本 %d", def.title, def.minBounds)
	}
	if m.Bounds < 2 && len(m.Proofs) > 0 {
		return ErrFormat.with("模块包说明无效")
	}
	if len(p.Files) > maxPackageFiles {
		return ErrFormat.with("模块包文件不符")
	}
	if !sort.SliceIsSorted(p.Files, func(i, j int) bool { return p.Files[i].Name < p.Files[j].Name }) {
		return ErrFormat.with("模块包文件未排序")
	}
	required, inflated := 0, 0
	for i, f := range p.Files {
		if !fileNamePattern.MatchString(f.Name) || (i > 0 && p.Files[i-1].Name == f.Name) {
			return ErrFormat.with("模块包文件不符")
		}
		if slices.Contains(def.reserved, f.Name) {
			return ErrFormat.withf("%s 是保留的文件名，尚未启用", f.Name)
		}
		switch {
		case slices.Contains(def.required(m.Bounds), f.Name):
			required++
		case def.known(f.Name, m.Bounds):
		default:
			return ErrFormat.with("模块包文件不符")
		}
		if f.SHA256 != sha256Hex(f.Data) {
			return ErrHash.with(f.Name)
		}
		inflated += len(f.Data)
	}
	if required != len(def.required(m.Bounds)) {
		return ErrFormat.with("模块包文件不符")
	}
	if def.heads != nil {
		if err := checkHeadCaps(def, p); err != nil {
			return err
		}
	} else if limit := def.capBytes(); limit > 0 && inflated > limit {
		return ErrTooLarge.withf("扩展中最多 %d KiB", limit>>10)
	}
	if err := checkProofs(def, p); err != nil {
		return err
	}
	if len(p.Cases) > maxCases {
		return ErrFormat.with("用例过多")
	}
	for _, c := range p.Cases {
		if c.Site != "" && m.Bounds < 2 {
			return ErrFormat.withf("用例「%s」：site 需要边界版本 2", c.Name)
		}
		if err := checkCase(def, c); err != nil {
			return err
		}
	}
	if dup := duplicateCase(p.Cases); dup != "" {
		return ErrFormat.withf("用例「%s」重复", dup)
	}
	return nil
}

// checkProofs checks a package's proofs against its module's proof rules: every proof names a file the package
// carries and a claim the module defines for it, no claim appears twice, every claim the module requires of a
// carried file is present, and each digest binds its claim, result and the file's bytes. It runs no check on the
// payload: cheap claims are re-run by rerunProofs, only once the package is authenticated.
func checkProofs(def *definition, p *Package) error {
	files := p.payload()
	seen := map[[2]string]bool{}
	for _, proof := range p.Manifest.Proofs {
		_, ok := def.proofRule(proof.File, proof.Claim)
		data, carried := files[proof.File]
		key := [2]string{proof.File, proof.Claim}
		if !ok || !carried || seen[key] || utf8.RuneCountInString(proof.Result) > maxProofResult {
			return ErrFormat.with("证明无效")
		}
		seen[key] = true
		if proof.Digest != ProofDigest(proof.Claim, proof.Result, data) {
			return ErrHash.withf("证明「%s」与文件 %s 不符", proof.Claim, proof.File)
		}
	}
	for _, rule := range def.proofs {
		if _, carried := files[rule.file]; carried && !seen[[2]string{rule.file, rule.claim}] {
			return ErrBounds.withf("缺少文件 %s 的证明「%s」", rule.file, rule.claim)
		}
	}
	return nil
}

// rerunProofs re-runs the cheap proof checks of an authenticated package (its hash matched a signed index entry, or
// the CLI packs it): each must give the result the package states. In the extension (extension true) the proofs of
// files the extension never decodes are not re-run; their digests were checked with the package.
func rerunProofs(def *definition, p *Package, extension bool) error {
	files := p.payload()
	for _, proof := range p.Manifest.Proofs {
		rule, _ := def.proofRule(proof.File, proof.Claim)
		if rule.check == nil || extension && !def.fileInExtension(proof.File) {
			continue
		}
		if result, err := rule.check(files[proof.File]); err != nil || result != proof.Result {
			return ErrBounds.withf("证明「%s」复核未通过", proof.Claim)
		}
	}
	return nil
}

func checkCase(def *definition, c Case) error {
	if c.Name == "" || utf8.RuneCountInString(c.Name) > maxCaseName || utf8.RuneCountInString(c.Input) > maxCaseInput {
		return ErrFormat.with("用例名称或输入无效")
	}
	if c.Site != "" && c.Site != CaseSiteBoth && c.Site != CaseSiteApp {
		return ErrFormat.withf("用例「%s」：site 无效", c.Name)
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

// NewPackage builds a package from a manifest, payload files and cases, and checks it. For BoundsVersion 2 without
// proofs in the manifest, it computes the module's cheap proofs (those the device re-runs) for the files given;
// heavy proofs must come in the manifest.
func NewPackage(m Manifest, files map[string][]byte, cases []Case) (*Package, error) {
	if def, ok := definitions[m.ID]; ok && m.Bounds >= 2 && m.Proofs == nil {
		for _, rule := range def.proofs {
			data, carried := files[rule.file]
			if !carried || rule.check == nil {
				continue
			}
			result, err := rule.check(data)
			if err != nil {
				return nil, ErrBounds.withf("证明「%s」未通过：%v", rule.claim, err)
			}
			m.Proofs = append(m.Proofs, Proof{File: rule.file, Claim: rule.claim, Result: result, Digest: ProofDigest(rule.claim, result, data)})
		}
	}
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

// MinCoreFor returns the smallest CoreVersion that understands a package built for bounds: 1 for BoundsVersion 1,
// whose formats every core reads, and 2 from BoundsVersion 2 (optional files, case sites, proofs), so an older app
// is never offered a package it would refuse.
func MinCoreFor(bounds int) int {
	if bounds >= 2 {
		return 2
	}
	return 1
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
		Size: int64(len(data)), SHA256: sha256Hex(data), MinCore: MinCoreFor(m.Bounds),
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
	if err := rerunProofs(def, p, false); err != nil {
		return err
	}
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
