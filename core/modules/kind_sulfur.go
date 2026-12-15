package modules

import (
	"errors"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Cuven Sulfur (DESIGN-SULFUR, docs/research/cuven-sulfur.md) is one signed module that carries the on-device models
// as heads: one package, one version, one update. Each head keeps its own form, inputs, site, cap and checks; Sulfur
// only packages them together.
//
//   - names (site app): the domain-risk model, an integer logistic regression (dga.Load) and its reference lists
//     (clean.NewReference). It is not a neural network: the tinynn candidate failed rule R (LEDGER-2026-12-W1:375),
//     so names.cvnn is reserved and a package carrying it is refused. The training evaluation in model.bin's Meta
//     must meet namesMaxFPR and namesMinRecall.
//   - throttle (site ext): the throttle thresholds, which act, and the optional tinynn classifier (throttle.cvnn),
//     which runs in shadow only and is proven at load (SiteThrottle, monotone).
//
// There is no shaping head: the app no longer turns on 报文大小整形 (the tunnel always passes shaping 0), so no
// shipped app reads the shaper's channel tables. The shaper module stays registered and unchanged.
//
// Built-in Sulfur v1 has no payload of its own: it names the domain-risk and throttle versions in use. Activating a
// Sulfur version above 1 makes its heads supersede those two modules; a rollback or a fallback re-applies them exactly.
// The tunnel extension checks the signature and the hash of the whole package, decodes the extension heads only and
// never decodes the names bytes; the extension's inflated count covers only the extension heads.
const Sulfur = "sulfur"

// head is one part of a multi-head module: its id, the plain job shown to the user, its site, its cap on payload
// bytes, its files (package name → the legacy module's file name), which of them are required, and the legacy module
// it supersedes.
type head struct {
	id, job, site string
	capKiB        int
	files         map[string]string
	required      []string
	legacy        string
}

// sulfurHeads are Sulfur's heads in order.
var sulfurHeads = []head{
	{
		id: "names", job: "识别可疑域名", site: SiteApp, capKiB: 512, legacy: DomainRisk,
		files: map[string]string{
			"names-model.bin": "model.bin", "names-confusables.txt": "confusables.txt", "names-dynamic.txt": "dynamic.txt",
			"names-system.txt": "system.txt", "names-trackers.txt": "trackers.txt", "names-wellknown.txt": "wellknown.txt",
		},
		required: []string{"names-confusables.txt", "names-dynamic.txt", "names-model.bin", "names-system.txt",
			"names-trackers.txt", "names-wellknown.txt"},
	},
	{
		id: "throttle", job: "发现限速", site: SiteExtension, capKiB: 32, legacy: Throttle,
		files: map[string]string{
			"throttle-params.json": "params.json", "throttle-rule.json": "rule.json", "throttle-plan.json": "plan.json",
			"throttle.cvnn": "classifier.cvnn",
		},
		required: []string{"throttle-params.json"},
	},
}

// sulfurReserved are file names Sulfur reserves and refuses until their head ships.
var sulfurReserved = []string{"names.cvnn"}

// The names head's evaluation gate on model.bin's Meta (the training's held-out benign false-positive rate and its
// synthetic-DGA recall; the built-in model has 0.0071 and 0.9124).
const (
	namesMaxFPR    = 0.01
	namesMinRecall = 0.90
)

// sulfurPayload is a Sulfur version's heads. names is nil where the names head is not decoded (the extension).
type sulfurPayload struct {
	names    *clean.Reference
	throttle wg.ThrottleParams
}

// headOf returns the head that carries the package file name.
func headOf(heads []head, name string) (head, bool) {
	for _, h := range heads {
		if _, ok := h.files[name]; ok {
			return h, true
		}
	}
	return head{}, false
}

// inExtension reports whether the tunnel extension uses the head.
func (h head) inExtension() bool { return h.site != SiteApp }

// legacyFiles returns the head's files from a package's payload under the legacy module's names.
func (h head) legacyFiles(files map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for name, legacy := range h.files {
		if data, ok := files[name]; ok {
			out[legacy] = data
		}
	}
	return out
}

// checkNamesEval checks the training evaluation in a names model's Meta against the gate.
func checkNamesEval(m *dga.Model) error {
	number := func(key string) (float64, bool) {
		v, ok := m.Meta[key].(float64)
		return v, ok
	}
	fpr, ok1 := number("benignTestFPR")
	recall, ok2 := number("syntheticRecall")
	if !ok1 || !ok2 {
		return ErrBounds.with("names-model.bin 缺少评估结果")
	}
	if !(fpr >= 0 && fpr <= namesMaxFPR) || !(recall >= namesMinRecall && recall <= 1) {
		return ErrBounds.withf("names-model.bin 的评估未达标（误报 %.4f，检出 %.4f）", fpr, recall)
	}
	return nil
}

// loadSulfur loads a package's heads. In the extension (extension true) only the extension heads are decoded; the
// names bytes are hashed with the package but never parsed.
func loadSulfur(files map[string][]byte, extension bool) (any, error) {
	p := &sulfurPayload{}
	for _, h := range sulfurHeads {
		if extension && !h.inExtension() {
			continue
		}
		legacy := h.legacyFiles(files)
		switch h.id {
		case "names":
			payload, err := loadDomainRisk(legacy)
			if err != nil {
				return nil, err
			}
			ref := payload.(*clean.Reference)
			if err := checkNamesEval(ref.Model()); err != nil {
				return nil, err
			}
			p.names = ref
		case "throttle":
			payload, err := loadThrottle(legacy)
			if err != nil {
				return nil, err
			}
			p.throttle = payload.(wg.ThrottleParams)
		}
	}
	return p, nil
}

// checkSulfurCase routes a case by its input: a window to the throttle head, a bare domain to the names head, which
// runs only in the app. Sulfur has no shaping head, so a trace is refused.
func checkSulfurCase(c Case) error {
	switch {
	case c.Trace != nil:
		return errors.New("Cuven Sulfur 不含报文整形")
	case c.Window != nil:
		return checkThrottleCase(c)
	case c.Site != CaseSiteApp:
		return errors.New("域名用例只在应用中运行（site 应为 app）")
	default:
		return checkDomainRiskCase(c)
	}
}

func runSulfur(payload any, c Case) CaseResult {
	p := payload.(*sulfurPayload)
	switch {
	case c.Window != nil:
		return runThrottle(p.throttle, c)
	case c.Trace != nil:
		return result(false, "Cuven Sulfur 不含报文整形")
	case p.names == nil:
		return result(false, "域名用例只在应用中运行")
	default:
		return runDomainRisk(p.names, c)
	}
}

func init() { register(sulfurDefinition()) }

func sulfurDefinition() *definition {
	var required, optional []string
	for _, h := range sulfurHeads {
		for name := range h.files {
			if slices.Contains(h.required, name) {
				required = append(required, name)
			} else {
				optional = append(optional, name)
			}
		}
	}
	slices.Sort(required)
	slices.Sort(optional)
	var cases []Case
	for _, c := range domainRiskDefinition().cases {
		c.Site = CaseSiteApp
		cases = append(cases, c)
	}
	cases = append(cases, throttleDefinition().cases...)
	jobs := make([]string, len(sulfurHeads))
	for i, h := range sulfurHeads {
		jobs[i] = h.job
	}
	return &definition{
		id: Sulfur, title: "Cuven Sulfur", kind: KindModel, builtinVersion: 1,
		notes:     strings.Join(jobs, "、") + "。都在本机运行。",
		files:     required,
		bounds:    2,
		minBounds: 2,
		optional:  optional,
		reserved:  sulfurReserved,
		heads:     sulfurHeads,
		proofs:    []proofRule{{file: "throttle.cvnn", claim: classifierProof, check: checkClassifierProof}},
		extension: true,
		builtin: func() (any, error) {
			return &sulfurPayload{names: clean.BuiltinReference(), throttle: wg.DefaultThrottleParams()}, nil
		},
		load:      func(files map[string][]byte) (any, error) { return loadSulfur(files, false) },
		loadSite:  loadSulfur,
		cases:     cases,
		checkCase: checkSulfurCase,
		run:       runSulfur,
		apply: func(payload any) {
			// The registry never applies a Sulfur that is not active (it re-applies the legacy modules instead); nil
			// restores the consumers' built-ins, as for every module.
			if payload == nil {
				clean.UseReference(nil)
				wg.UseThrottle(nil)
				return
			}
			p := payload.(*sulfurPayload)
			if p.names != nil {
				clean.UseReference(p.names)
			}
			params := p.throttle
			wg.UseThrottle(&params)
		},
	}
}

// supersedes returns the legacy modules whose payload the module's heads replace while it is active.
func (d *definition) supersedes() []string {
	var out []string
	for _, h := range d.heads {
		out = append(out, h.legacy)
	}
	return out
}

// headPayloads returns the bytes each head of p carries, by head id, and the bytes of the heads the extension uses.
func headPayloads(d *definition, p *Package) (map[string]int, int) {
	sizes := map[string]int{}
	extension := 0
	for _, f := range p.Files {
		h, ok := headOf(d.heads, f.Name)
		if !ok {
			continue
		}
		sizes[h.id] += len(f.Data)
		if h.inExtension() {
			extension += len(f.Data)
		}
	}
	return sizes, extension
}

// checkHeadCaps applies each head's cap to that head's own files, and the module's extension cap to the heads the
// extension uses.
func checkHeadCaps(d *definition, p *Package) error {
	sizes, extension := headPayloads(d, p)
	for _, h := range d.heads {
		if sizes[h.id] > h.capKiB<<10 {
			return ErrTooLarge.withf("%s 最多 %d KiB", h.job, h.capKiB)
		}
	}
	if limit := d.capBytes(); limit > 0 && extension > limit {
		return ErrTooLarge.withf("扩展中最多 %d KiB", limit>>10)
	}
	return nil
}

// extensionPayload returns the bytes of p that count against the extension's inflated total: the extension heads'
// files for a multi-head module, every file otherwise.
func extensionPayload(d *definition, p *Package) int {
	if d.heads != nil {
		_, extension := headPayloads(d, p)
		return extension
	}
	return payloadSize(p)
}

// HeadEntry is one head of a multi-head module in ModulesList: {"id":"names","job":"识别可疑域名","site":"app",
// "module":"domain-risk","version":1}. module and version say what runs for it now: the module's own active version,
// or the legacy module's version in use while the module is at its built-in version.
type HeadEntry struct {
	ID      string `json:"id"`
	Job     string `json:"job"`
	Site    string `json:"site"`
	Module  string `json:"module"`
	Version int64  `json:"version"`
}

// SulfurHead describes one of Sulfur's heads for the tools (cmd/cuven-sulfur): Files maps each package file name to
// the file name the head's own trainer writes (the legacy module's), Required lists the package files it must carry,
// and Legacy is the module it supersedes.
type SulfurHead struct {
	ID, Job, Site string
	CapKiB        int
	Files         map[string]string
	Required      []string
	Legacy        string
}

// SulfurHeads returns Sulfur's heads in order.
func SulfurHeads() []SulfurHead {
	out := make([]SulfurHead, 0, len(sulfurHeads))
	for _, h := range sulfurHeads {
		files := make(map[string]string, len(h.files))
		for k, v := range h.files {
			files[k] = v
		}
		out = append(out, SulfurHead{ID: h.id, Job: h.job, Site: h.site, CapKiB: h.capKiB, Files: files,
			Required: slices.Clone(h.required), Legacy: h.legacy})
	}
	return out
}

// SulfurReserved returns the file names Sulfur reserves and refuses (names.cvnn).
func SulfurReserved() []string { return slices.Clone(sulfurReserved) }

// SulfurCaseHead returns the head a Sulfur case runs on: "throttle" for a window, "names" for a bare input, and ""
// for a trace, which Sulfur refuses.
func SulfurCaseHead(c Case) string {
	switch {
	case c.Trace != nil:
		return ""
	case c.Window != nil:
		return "throttle"
	default:
		return "names"
	}
}
