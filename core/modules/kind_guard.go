package modules

import (
	"errors"
	"fmt"
	"slices"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

// Exemption-guard case expectations: "denied" (the name can never be exempt), "allowed" (it can, as an exact and as
// a suffix rule), or one of the hard-block codes below, which Check must return for an exact rule on the name.
const (
	expectDenied  = "denied"
	expectAllowed = "allowed"
)

var guardCodes = []names.Code{
	names.SpecialUse, names.UnknownTLD, names.PublicSuffix, names.MultiTenant, names.PathTenant,
	names.WildcardIP, names.ResolverHost, names.STUNHost, names.IPEcho,
}

var guardCodeText = map[names.Code]string{
	names.Invalid: "无效名称", names.IPLiteral: "IP 地址", names.TooLong: "名称过长", names.TooDeep: "层级过多",
	names.SpecialUse: "本地或保留名称", names.UnknownTLD: "不存在的顶级域", names.PublicSuffix: "公共后缀",
	names.MultiTenant: "多租户服务", names.PathTenant: "按路径区分的多租户服务", names.WildcardIP: "泛解析 DNS",
	names.ResolverHost: "公共 DNS", names.STUNHost: "STUN 服务", names.IPEcho: "地址回显服务",
}

func loadGuard(files map[string][]byte) (any, error) {
	lists, err := names.ParseLists(files)
	if err != nil {
		return nil, ErrFormat.with(err.Error())
	}
	guard, err := names.NewGuard(lists)
	if err != nil {
		return nil, ErrFormat.with(err.Error())
	}
	// Updates may add, never remove: every list is a superset of the built-in one.
	builtin := names.BuiltinLists()
	for _, file := range names.ListFiles {
		have := map[string]bool{}
		for _, entry := range lists.Entries(file) {
			have[entry] = true
		}
		for _, entry := range builtin.Entries(file) {
			if !have[entry] {
				return nil, ErrBounds.withf("%s 缺少内置条目 %s，更新只能增加条目", file, entry)
			}
		}
	}
	return guard, nil
}

func checkGuardCase(c Case) error {
	if c.Window != nil || c.Trace != nil {
		return errors.New("只需要 input")
	}
	if c.Expect != expectDenied && c.Expect != expectAllowed && !slices.Contains(guardCodes, names.Code(c.Expect)) {
		return fmt.Errorf("未知的 expect %q", c.Expect)
	}
	if name, _, code := names.Normalize(c.Input); name == "" || (code != names.OK && code != names.PublicSuffix) {
		return errors.New("input 不是域名")
	}
	return nil
}

func runGuard(payload any, c Case) CaseResult {
	g := payload.(*names.Guard)
	name, _, _ := names.Normalize(c.Input)
	exact, suffix := g.Check(name, true, nil), g.Check(name, false, nil)
	carved := g.IsCarvedOut(name)
	var pass bool
	switch c.Expect {
	case expectDenied:
		pass = exact != names.OK || carved
	case expectAllowed:
		pass = exact == names.OK && suffix == names.OK && !carved
	default:
		pass = exact == names.Code(c.Expect)
	}
	output := "可以设为例外"
	switch {
	case exact != names.OK:
		output = "永不例外：" + guardCodeText[exact]
	case carved:
		output = "永不例外：属于公共 DNS、STUN 或地址回显服务"
	case suffix != names.OK:
		output = "只能精确例外：" + guardCodeText[suffix]
	}
	return result(pass, output)
}

func init() { register(guardDefinition()) }

func guardDefinition() *definition {
	files := slices.Clone(names.ListFiles)
	slices.Sort(files)
	denied := func(name, input string) Case {
		return Case{Name: name, Input: input, Required: true, Expect: expectDenied}
	}
	return &definition{
		id: ExemptionGuard, title: "例外网络防护名单", kind: KindRuleset, builtinVersion: 1,
		notes:     "公共 DNS、STUN 和地址回显等服务永远不能设为例外，以免泄露真实地址。更新只能增加条目。",
		files:     files,
		extension: true,
		builtin:   func() (any, error) { return names.BuiltinGuard(), nil },
		load:      loadGuard,
		cases: []Case{
			denied("Google 公共 DNS 不能例外", "dns.google"),
			denied("Cloudflare DoH 不能例外", "cloudflare-dns.com"),
			denied("DNSPod DoH 不能例外", "doh.pub"),
			denied("阿里公共 DNS 不能例外", "dns.alidns.com"),
			denied("公共 DNS 的子域也不能例外", "edge.dns.google"),
			denied("Google STUN 不能例外", "stun.l.google.com"),
			denied("Cloudflare STUN 不能例外", "stun.cloudflare.com"),
			denied("地址回显服务不能例外", "api.ipify.org"),
			denied("ifconfig.me 不能例外", "ifconfig.me"),
			{Name: "普通网站可以例外", Input: "mybank-online.com", Expect: expectAllowed},
		},
		checkCase: checkGuardCase,
		run:       runGuard,
		apply: func(payload any) {
			if payload == nil {
				names.UseGuard(nil)
				return
			}
			names.UseGuard(payload.(*names.Guard))
		},
	}
}
