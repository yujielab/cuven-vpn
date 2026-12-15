package modules

import (
	"fmt"
	"slices"
)

// Module ids. The first four have kinds today; the others are reserved in core/REGISTRY.md and get a kind file
// (kind_<name>.go) when their lane lands.
const (
	Shaper         = "shaper"
	DomainRisk     = "domain-risk"
	ExemptionGuard = "exemption-guard"
	Throttle       = "throttle"

	TrackerCore   = "tracker-core"   // DESIGN13 追踪器名单
	Fingerprint   = "fingerprint"    // DESIGN14 X10
	CoverMachine  = "cover-machine"  // DESIGN15 WP-CMR machine definitions
	FlightProfile = "flight-profile" // DESIGN15 I2a
	Selfcheck     = "selfcheck"      // DESIGN15 I7
	Release       = "release"        // DESIGN12 U7
	TrackerFlow   = "trackerflow"    // DESIGN12 U9b
)

// Kinds, as ModulesList reports them.
const (
	KindModel   = "model"
	KindRuleset = "ruleset"
	KindParams  = "params"
	KindFixed   = "fixed"
)

// Sites: where a module's payload is used.
const (
	SiteApp       = "app"
	SiteExtension = "ext"
	SiteBoth      = "both"
)

// Groups of the security component matrix.
const (
	GroupTransport = "传输加密"
	GroupLeak      = "防泄漏"
	GroupPrivacy   = "隐私"
	GroupModules   = "智能模块"
)

// definition is one replaceable module: data only, never code.
type definition struct {
	id, title, kind, notes string
	// builtinVersion is the version of the compiled-in payload. ModulesList reports it, a fallback returns to it,
	// and a package at or below it is never staged or activated.
	builtinVersion int64
	// files are the payload's required file names, sorted.
	files []string
	// filesV2, when set, replaces files as the required files of a BoundsVersion 2 package (a new payload format:
	// the shaper's channel tables replace its v1 network), sorted.
	filesV2 []string
	// optional are the file names a package may add from BoundsVersion 2 (ROADMAP16 §1.4: optional fields).
	optional []string
	// bounds is the highest BoundsVersion the module accepts; 0 means 1. A module raises it when its kind file
	// adopts BoundsVersion 2 (optional files, case sites, proofs).
	bounds int
	// proofs are the release-time proofs a package must carry for each file it carries (BoundsVersion 2).
	proofs []proofRule
	// extension reports whether the tunnel extension uses the module, so ModulesExportForExtension carries it. It
	// must agree with the module's site in the registry: true for ext and both.
	extension bool
	// builtin returns the compiled-in payload (version builtinVersion).
	builtin func() (any, error)
	// load parses a payload and checks its bounds, which are never weaker than the built-in's.
	load func(files map[string][]byte) (any, error)
	// cases are the built-in invariant cases of the module type.
	cases []Case
	// checkCase checks a package case's fields for this module type.
	checkCase func(Case) error
	// run evaluates one case on a payload.
	run func(payload any, c Case) CaseResult
	// apply makes payload the one the consumer package uses; nil restores the built-in.
	apply func(payload any)
	// loadSite, when set, replaces load where the site matters: in the tunnel extension (extension true) it decodes
	// only the parts the extension uses (Cuven Sulfur's extension heads).
	loadSite func(files map[string][]byte, extension bool) (any, error)
	// minBounds is the lowest BoundsVersion the module accepts; 0 means 1.
	minBounds int
	// reserved are file names the module reserves and refuses until they ship.
	reserved []string
	// heads, when set, are the parts of a multi-head module (Cuven Sulfur): each has its own files, site and cap, and
	// supersedes a legacy module while the module is active.
	heads []head
}

// loadFor loads a payload for the extension (extension true) or the app.
func (d *definition) loadFor(files map[string][]byte, extension bool) (any, error) {
	if d.loadSite != nil {
		return d.loadSite(files, extension)
	}
	return d.load(files)
}

// fileInExtension reports whether the extension decodes the payload file name: every file, except those of a head
// that only the app uses.
func (d *definition) fileInExtension(name string) bool {
	if h, ok := headOf(d.heads, name); ok {
		return h.inExtension()
	}
	return true
}

func (d *definition) hasFile(name string) bool {
	_, found := slices.BinarySearch(d.files, name)
	return found
}

// required returns the required files of a package built for bounds.
func (d *definition) required(bounds int) []string {
	if bounds >= 2 && d.filesV2 != nil {
		return d.filesV2
	}
	return d.files
}

// known reports whether name is a file a package for bounds may carry.
func (d *definition) known(name string, bounds int) bool {
	return slices.Contains(d.required(bounds), name) || bounds >= 2 && slices.Contains(d.optional, name)
}

// maxBounds returns the highest BoundsVersion the module accepts.
func (d *definition) maxBounds() int { return min(max(d.bounds, 1), BoundsVersion) }

// capBytes returns the module's cap on inflated payload bytes in the tunnel extension, 0 for an app-only module.
func (d *definition) capBytes() int {
	if !d.extension {
		return 0
	}
	return slots[d.id].capKiB << 10
}

// transferBytes returns the most payload bytes a package of the module may carry to the tunnel extension: its cap,
// or for a multi-head module every head's cap, since the extension must hash the whole package even though it
// decodes only its own heads.
func (d *definition) transferBytes() int {
	if !d.extension || d.heads == nil {
		return d.capBytes()
	}
	n := 0
	for _, h := range d.heads {
		n += h.capKiB << 10
	}
	return n
}

// proofRule is one proof a module requires of one payload file. check, when not nil, re-runs a cheap claim on the
// device and returns its result; heavy claims (exhaustive enumeration) have no check and rest on the signed binding.
type proofRule struct {
	file, claim string
	check       func(data []byte) (string, error)
}

func (d *definition) proofRule(file, claim string) (proofRule, bool) {
	for _, rule := range d.proofs {
		if rule.file == file && rule.claim == claim {
			return rule, true
		}
	}
	return proofRule{}, false
}

// slot is a module's row in the module registry of core/REGISTRY.md: its kind, its site, its order key (the order
// of ModulesList and of exports) and its extension cap in KiB of inflated payload (0 for an app-only module; the
// caps are enforced from W2, at ModulesActivate and at import).
type slot struct {
	kind   string
	site   string
	order  int
	capKiB int
}

// slots is the module registry. Only the ids here can register, each under its own kind, site and order key, so a
// new module never edits definitions, moduleOrder or fixedComponents: its kind file calls register from init.
var slots = map[string]slot{
	Shaper:         {KindModel, SiteExtension, 10, 56},
	Sulfur:         {KindModel, SiteBoth, 15, 32},
	DomainRisk:     {KindModel, SiteApp, 20, 0},
	ExemptionGuard: {KindRuleset, SiteBoth, 30, 64},
	Throttle:       {KindParams, SiteExtension, 40, 32},
	TrackerCore:    {KindRuleset, SiteBoth, 50, 1024},
	Fingerprint:    {KindParams, SiteBoth, 60, 64},
	CoverMachine:   {KindParams, SiteExtension, 70, 64},
	FlightProfile:  {KindParams, SiteExtension, 80, 16},
	Selfcheck:      {KindModel, SiteExtension, 90, 64},
	Release:        {KindModel, SiteExtension, 100, 8},
	TrackerFlow:    {KindModel, SiteExtension, 110, 128},
}

// Extension totals of the registry (KTX, enforced from W2): compressed and inflated bytes of every module the
// extension carries.
const (
	ExtensionTotalCompressed = 2 << 20
	ExtensionTotalInflated   = 4 << 20
)

// definitions holds the registered modules and moduleOrder their ids by order key. Kind files fill both from init
// through register; they never change afterwards.
var (
	definitions = map[string]*definition{}
	moduleOrder []string
)

// register adds a module from its kind file's init. It panics, so that the build's tests fail, for an id without a
// slot in the registry, a second registration, a kind or extension flag that differs from the slot, or a built-in
// version below 1.
func register(def *definition) {
	s, ok := slots[def.id]
	switch {
	case !ok:
		panic(fmt.Sprintf("modules: %q has no slot in core/REGISTRY.md", def.id))
	case definitions[def.id] != nil:
		panic(fmt.Sprintf("modules: %q registered twice", def.id))
	case def.kind != s.kind:
		panic(fmt.Sprintf("modules: %q registered as %s, its slot says %s", def.id, def.kind, s.kind))
	case def.extension != (s.site != SiteApp):
		panic(fmt.Sprintf("modules: %q extension flag disagrees with site %s", def.id, s.site))
	case def.builtinVersion < 1:
		panic(fmt.Sprintf("modules: %q has no built-in version", def.id))
	case def.bounds > BoundsVersion:
		panic(fmt.Sprintf("modules: %q accepts bounds %d above the core's %d", def.id, def.bounds, BoundsVersion))
	}
	if def.filesV2 != nil && (def.bounds < 2 || !slices.IsSorted(def.filesV2)) {
		panic(fmt.Sprintf("modules: %q has v2 files without bounds 2", def.id))
	}
	for _, name := range def.optional {
		if def.hasFile(name) || slices.Contains(def.filesV2, name) || def.bounds < 2 {
			panic(fmt.Sprintf("modules: %q optional file %q needs bounds 2 and a name of its own", def.id, name))
		}
	}
	for _, rule := range def.proofs {
		if !def.hasFile(rule.file) && !slices.Contains(def.filesV2, rule.file) && !slices.Contains(def.optional, rule.file) {
			panic(fmt.Sprintf("modules: %q proof for unknown file %q", def.id, rule.file))
		}
	}
	definitions[def.id] = def
	at, _ := slices.BinarySearchFunc(moduleOrder, s.order, func(id string, order int) int { return slots[id].order - order })
	moduleOrder = slices.Insert(moduleOrder, at, def.id)
}

// Registration is a registered module as the registry places it, for the registry's own checks.
type Registration struct {
	ID, Kind, Site string
	Order          int
	CapKiB         int
	BuiltinVersion int64
}

// Registered returns the registered modules in order.
func Registered() []Registration {
	out := make([]Registration, 0, len(moduleOrder))
	for _, id := range moduleOrder {
		s, def := slots[id], definitions[id]
		out = append(out, Registration{ID: id, Kind: s.kind, Site: s.site, Order: s.order, CapKiB: s.capKiB, BuiltinVersion: def.builtinVersion})
	}
	return out
}

// Reserved returns every slot of the registry, registered or not, in order.
func Reserved() []Registration {
	out := make([]Registration, 0, len(slots))
	for id, s := range slots {
		out = append(out, Registration{ID: id, Kind: s.kind, Site: s.site, Order: s.order, CapKiB: s.capKiB})
	}
	slices.SortFunc(out, func(a, b Registration) int { return a.Order - b.Order })
	return out
}

// fixedComponent is a security component compiled into the app. It is listed with the app build as its version and
// cannot be replaced.
type fixedComponent struct {
	id, title, group, notes string
}

// fixedComponents are the matrix rows of the fixed components, in order. Rows reserved in core/REGISTRY.md join this
// list only when their component ships, so ModulesList never shows a row for something that does not exist.
var fixedComponents = []fixedComponent{
	{"certificate-pinning", "证书固定", GroupTransport, "只接受与二维码中指纹一致的服务器证书。"},
	{"envelope-v3", "v3 信封加密", GroupTransport, "每个报文都经过认证加密，时间不符的报文会被拒绝。"},
	{"post-quantum", "后量子加密", GroupTransport, "密钥交换使用后量子算法。"},
	{"fail-closed", "断开时阻止流量", GroupLeak, "连接中断或失败时阻止流量，不会改走隧道外。"},
	{"always-blocked", "始终阻止的地址", GroupLeak, "回环、链路本地（含云元数据服务）、组播和广播地址始终阻止。"},
	{"prevent-bypass", "防止应用绕过 VPN", GroupLeak, "所有应用的流量都必须经过隧道。"},
	{"lan-blocking", "阻止局域网访问", GroupLeak, "阻止访问局域网中的设备。"},
	{"cover-traffic", "掩护流量", GroupPrivacy, "在报文之间加入随机的掩护流量并打乱保活时间。"},
}

// reservedRows are the matrix rows core/REGISTRY.md reserves for components still being built, by id and title.
// Each moves into fixedComponents, with its group and notes, in the release where its component ships.
var reservedRows = [][2]string{
	{"local-hardening", "本机加固"},
	{"tracker-shield", "追踪器拦截"},
	{"encrypted-resolver", "加密解析"},
	{"mirage", "Mirage"},
	{"pq-forward-secrecy", "后量子前向安全"},
	{"chain-mode", "链路模式"},
	{"tunnel-cc", "隧道拥塞控制"},
}

// ReservedRows returns the ids of the reserved matrix rows, for the registry's own checks.
func ReservedRows() []string {
	out := make([]string, len(reservedRows))
	for i, row := range reservedRows {
		out[i] = row[0]
	}
	return out
}

// FixedComponentIDs returns the ids of the fixed components in matrix order, for the registry's own checks.
func FixedComponentIDs() []string {
	out := make([]string, len(fixedComponents))
	for i, c := range fixedComponents {
		out[i] = c.id
	}
	return out
}
