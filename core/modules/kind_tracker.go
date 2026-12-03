//go:build trackercore

// The tracker-core kind (D13-MODULE) registers only under the trackercore tag until its first package is signed and
// published (R-02, the lead's signing session) and the module core's tests list it (N8): registering it changes
// ModulesList and needs a published package for every registered id. Its own tests run with -tags trackercore.

package modules

import (
	"errors"
	"fmt"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/shield"
	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Tracker-core case expectations (DESIGN13 §6): "blocked" (a catalogue name: must-block probes), "passed" (the
// never-break suite: sign-in, payment, captcha, push, crash reporting, deep links, Apple, the DoH presets, the module
// source, the speed test) and "cloaked" (a name inside a CNAME-cloaking target zone).
const (
	expectBlocked = "blocked"
	expectPassed  = "passed"
	expectCloaked = "cloaked"
	// expectCounted: a catalogue name, verified or documented (a must-block probe whose evidence the Lab has not
	// verified yet is counted, not blocked; an update that verifies it keeps the case passing).
	expectCounted = "counted"
)

// trackerPayload is a loaded catalogue and its compiled set.
type trackerPayload struct {
	catalog *trackerdata.Catalog
	set     *shield.Set
}

// trackerPolicy applies the bounds that need the public suffix list (DESIGN13 §6), which trackerdata cannot import:
// no catalogue suffix or cloak target is a public suffix, special-use, unknown-TLD, multi-tenant or path-tenant name.
func trackerPolicy(c *trackerdata.Catalog) error {
	check := func(name string) error {
		switch code := names.Check(name, true, nil); code {
		case names.OK, names.ResolverHost, names.STUNHost, names.IPEcho:
			return nil
		default:
			return ErrBounds.withf("%s：%s", name, guardCodeText[code])
		}
	}
	for _, s := range c.Services {
		for _, name := range s.Names() {
			if err := check(name); err != nil {
				return err
			}
		}
	}
	for _, t := range c.Cloak {
		if err := check(t.Suffix); err != nil {
			return err
		}
	}
	return nil
}

func loadTracker(files map[string][]byte) (any, error) {
	c, err := trackerdata.Load(files, 1)
	if err != nil {
		if errors.Is(err, trackerdata.ErrBounds) {
			return nil, ErrBounds.with(err.Error())
		}
		return nil, ErrFormat.with(err.Error())
	}
	if err := trackerPolicy(c); err != nil {
		return nil, err
	}
	// The never-block list only grows: every built-in entry stays.
	builtin := trackerdata.Builtin()
	have := map[string]bool{}
	for _, name := range c.Allow {
		have[name] = true
	}
	for _, name := range builtin.Allow {
		if !have[name] {
			return nil, ErrBounds.withf("更新删除了永不拦截的条目 %s", name)
		}
	}
	// Ids are append-only (DESIGN13 §6): a built-in id keeps its service. Remembered 放行 is kept as service ids, so a
	// reused id would carry a user's 放行 over to another service.
	for _, s := range builtin.Services {
		if u := c.Service(s.ID); u != nil && u.Name != s.Name {
			return nil, ErrBounds.withf("更新把服务编号 %d 用于另一个服务", s.ID)
		}
	}
	// Verified only grows (the I4 floor): every name a built-in verified service blocks stays a verified suffix of
	// the same service id (a move would let a remembered 放行 of another service stop blocking it).
	blocking := map[string]uint16{}
	for _, s := range c.Services {
		if s.Verified() {
			for _, suffix := range s.Suffixes {
				blocking[suffix] = s.ID
			}
		}
	}
	for _, s := range builtin.Services {
		if !s.Verified() {
			continue
		}
		for _, suffix := range s.Suffixes {
			if blocking[suffix] != s.ID {
				return nil, ErrBounds.withf("更新取消了已核实的拦截条目 %s", suffix)
			}
		}
	}
	// Nor does a verified entry nested inside a built-in verified zone under another id take that subtree over (the
	// longest listed suffix decides, so a 放行 of the other service would unblock it).
	builtinOwner, err := keepsOwners(builtin, c)
	if err != nil {
		return nil, err
	}
	// Nor does a counted-only entry nested inside a built-in verified zone take that subtree over. Defence in depth:
	// with the floor above, trackerdata.Load already refuses it; this keeps holding if that floor is ever relaxed.
	builtinVerified := map[string]bool{}
	for suffix := range builtinOwner {
		builtinVerified[suffix] = true
	}
	for i := range c.Services {
		if name, _ := c.Services[i].UnderVerified(builtinVerified); name != "" {
			return nil, ErrBounds.withf("更新把已核实的拦截范围内的 %s 改为只计数", name)
		}
	}
	// An update replaces the catalogue, never empties it: it keeps ≥ 90 % of the built-in's suffixes.
	if !trackerdata.Churn(builtin, c) {
		return nil, ErrBounds.with("更新删除了太多内置条目")
	}
	return &trackerPayload{catalog: c, set: shield.NewSet(c, 0, nil)}, nil
}

// keepsOwners refuses an update that hands a built-in verified name to another service: for each verified suffix
// of the update, the longest built-in verified suffix of it (itself included; the built-in's own decision) must be
// owned by the same id. It returns the built-in's verified suffixes with their ids.
func keepsOwners(builtin, c *trackerdata.Catalog) (map[string]uint16, error) {
	builtinOwner := map[string]uint16{}
	for _, s := range builtin.Services {
		if s.Verified() {
			for _, suffix := range s.Suffixes {
				builtinOwner[suffix] = s.ID
			}
		}
	}
	for _, s := range c.Services {
		if !s.Verified() {
			continue
		}
		for _, suffix := range s.Suffixes {
			// The built-in's own decision: the longest built-in verified suffix of this one (itself included) names
			// the service that blocks it today, and it must stay that service (a built-in that nests one verified
			// service inside another still loads as an update).
			for parent := range trackerdata.Suffixes(suffix) {
				if owner, ok := builtinOwner[parent]; ok {
					if owner != s.ID {
						return nil, ErrBounds.withf("更新把已核实的拦截范围 %s 内的 %s 交给了另一个服务", parent, suffix)
					}
					break
				}
			}
		}
	}
	return builtinOwner, nil
}

func builtinTracker() (any, error) {
	c := trackerdata.Builtin()
	return &trackerPayload{catalog: c, set: shield.NewSet(c, trackerdata.BuiltinVersion, nil)}, nil
}

func checkTrackerCase(c Case) error {
	if c.Window != nil || c.Trace != nil {
		return errors.New("只需要 input")
	}
	switch c.Expect {
	case expectBlocked, expectCounted, expectPassed, expectCloaked:
	default:
		return fmt.Errorf("未知的 expect %q", c.Expect)
	}
	if name, _, code := names.Normalize(c.Input); name == "" || code != names.OK {
		return errors.New("input 不是域名")
	}
	return nil
}

func runTracker(payload any, c Case) CaseResult {
	p := payload.(*trackerPayload)
	name, _, _ := names.Normalize(c.Input)
	listed, verified, cloaked, cloakVerified, service := p.set.Classify([]byte(name))
	var pass bool
	switch c.Expect {
	case expectBlocked:
		pass = listed && verified
	case expectCounted:
		pass = listed
	case expectPassed:
		pass = !listed && !cloaked
	case expectCloaked:
		pass = cloaked
	}
	serviceName := ""
	if s := p.catalog.Service(service); s != nil {
		serviceName = "：" + s.Name
	}
	output := "放行"
	switch {
	case listed && verified:
		output = "拦截" + serviceName
	case listed:
		output = "疑似追踪（未核实），只计数" + serviceName
	case cloaked && cloakVerified:
		output = "伪装识别：别名指向追踪服务时拦截" + serviceName
	case cloaked:
		output = "伪装识别：别名指向追踪服务时只计数（证据未核实）" + serviceName
	}
	return result(pass, output)
}

func init() { register(trackerDefinition()) }

func trackerDefinition() *definition {
	blocked := func(name, input string) Case {
		return Case{Name: name, Input: input, Required: true, Expect: expectBlocked}
	}
	passed := func(name, input string) Case {
		return Case{Name: name, Input: input, Required: true, Expect: expectPassed}
	}
	cases := []Case{}
	// The must-block probes: the ones whose built-in service is Lab-verified must block; the others must at least be
	// listed (counted). Verified only grows, so an update never turns a blocking probe into a counted one.
	builtin := trackerdata.Builtin()
	verifiedName := map[string]bool{}
	for _, s := range builtin.Services {
		if s.Verified() {
			for _, suffix := range s.Suffixes {
				verifiedName[suffix] = true
			}
		}
	}
	for _, name := range trackerdata.MustBlock {
		if verifiedName[name] {
			cases = append(cases, blocked("必拦："+name, "probe."+name))
		} else {
			cases = append(cases, Case{Name: "名单内（未核实，只计数）：" + name, Input: "probe." + name, Required: true, Expect: expectCounted})
		}
	}
	cases = append(cases,
		passed("Apple 账户可用", "appleid.apple.com"),
		passed("iCloud 可用", "p01-contacts.icloud.com"),
		passed("App Store 资源可用", "is1-ssl.mzstatic.com"),
		passed("Apple 推送可用", "api.push.apple.com"),
		passed("Google 登录可用", "accounts.google.com"),
		passed("微信登录可用", "open.weixin.qq.com"),
		passed("微信接口可用", "api.weixin.qq.com"),
		passed("支付宝可用", "openapi.alipay.com"),
		passed("支付宝客户端接口可用", "mapi.alipay.com"),
		passed("Stripe 支付可用", "api.stripe.com"),
		passed("PayPal 可用", "www.paypal.com"),
		passed("reCAPTCHA 验证码可用", "www.recaptcha.net"),
		passed("hCaptcha 验证码可用", "hcaptcha.com"),
		passed("Firebase 推送可用", "fcm.googleapis.com"),
		passed("Crashlytics 崩溃上报可用", "firebasecrashlytics.googleapis.com"),
		passed("Sentry 崩溃上报可用", "o1.ingest.sentry.io"),
		passed("AppsFlyer 深度链接可用", "app.onelink.me"),
		passed("Branch 深度链接可用", "example.app.link"),
		passed("Cloudflare DoH 可用", "cloudflare-dns.com"),
		passed("Google DoH 可用", "dns.google"),
		passed("Quad9 DoH 可用", "dns.quad9.net"),
		passed("模块来源可用", "raw.githubusercontent.com"),
		passed("测速可用", "speed.cloudflare.com"),
		passed("普通网站不受影响", "www.example.com"),
		Case{Name: "第一方子域名经 Adobe 别名", Input: "metrics.shop-example.com.sc.omtrdc.net", Required: true, Expect: expectCloaked},
	)
	return &definition{
		id: TrackerCore, title: "追踪器名单", kind: KindRuleset, builtinVersion: trackerdata.BuiltinVersion,
		notes: "按服务器名称拦截第三方广告、统计分析、归因和指纹服务器。只有经追踪器实验室核实证据的条目会拦截，" +
			"其余只计数（疑似追踪，未核实）。不拦截登录、支付、验证码、推送、崩溃上报、深度链接和 Apple 的域名。" +
			"更新只能增加已核实和永不拦截的条目，并至少保留九成内置条目。",
		files:     []string{trackerdata.AllowFile, trackerdata.CatalogFile, trackerdata.CloakFile},
		extension: true,
		builtin:   builtinTracker,
		load:      loadTracker,
		cases:     cases,
		checkCase: checkTrackerCase,
		run:       runTracker,
		apply: func(payload any) {
			if payload == nil {
				shield.UseCatalog(nil, 0)
				return
			}
			shield.UseCatalog(payload.(*trackerPayload).catalog, 0)
		},
	}
}
