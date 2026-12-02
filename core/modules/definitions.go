package modules

import "slices"

// Module ids.
const (
	Shaper         = "shaper"
	DomainRisk     = "domain-risk"
	ExemptionGuard = "exemption-guard"
	Throttle       = "throttle"
)

// Kinds, as ModulesList reports them.
const (
	KindModel   = "model"
	KindRuleset = "ruleset"
	KindParams  = "params"
	KindFixed   = "fixed"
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
	// files are the payload's file names, sorted.
	files []string
	// extension reports whether the tunnel extension uses the module, so ModulesExportForExtension carries it.
	extension bool
	// builtin returns the compiled-in payload (built-in version 1).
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
}

func (d *definition) hasFile(name string) bool {
	_, found := slices.BinarySearch(d.files, name)
	return found
}

// moduleOrder is the order ModulesList and exports use.
var moduleOrder = []string{Shaper, DomainRisk, ExemptionGuard, Throttle}

// definitions holds the four modules. It is filled once at package initialization and never changed.
var definitions = map[string]*definition{
	Shaper:         shaperDefinition(),
	DomainRisk:     domainRiskDefinition(),
	ExemptionGuard: guardDefinition(),
	Throttle:       throttleDefinition(),
}

// fixedComponent is a security component compiled into the app. It is listed with the app build as its version and
// cannot be replaced.
type fixedComponent struct {
	id, title, group, notes string
}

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
