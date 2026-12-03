package modules

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

// Domain-risk case expectations: "benign" (no risk flag), "flagged" (any risk flag), or one flag code, which must
// be among the flags.
const (
	expectBenign  = "benign"
	expectFlagged = "flagged"
)

var riskCodes = []string{"dga", "typo", "lookalike", "tracker", "dynamic"}

var riskText = map[string]string{
	"dga": "像随机生成", "typo": "拼写相近", "lookalike": "仿冒字符", "tracker": "跟踪", "dynamic": "动态域名", "shape": "结构异常",
}

func loadDomainRisk(files map[string][]byte) (any, error) {
	model, err := dga.Load(files["model.bin"])
	if err != nil {
		return nil, ErrFormat.with("model.bin")
	}
	lists := make(map[string][]byte, len(clean.ReferenceFiles))
	for _, file := range clean.ReferenceFiles {
		lists[file] = files[file]
	}
	ref, err := clean.NewReference(model, lists)
	if err != nil {
		return nil, ErrFormat.with(err.Error())
	}
	return ref, nil
}

func builtinDomainRisk() (any, error) {
	ref := clean.BuiltinReference()
	if ref.Model() == nil {
		return nil, errors.New("the embedded DGA model does not load")
	}
	return ref, nil
}

func checkDomainRiskCase(c Case) error {
	if c.Window != nil || c.Trace != nil {
		return errors.New("只需要 input")
	}
	if c.Expect != expectBenign && c.Expect != expectFlagged && !slices.Contains(riskCodes, c.Expect) {
		return fmt.Errorf("未知的 expect %q", c.Expect)
	}
	if _, _, code := names.Normalize(c.Input); code != names.OK {
		return errors.New("input 不是域名")
	}
	return nil
}

func runDomainRisk(payload any, c Case) CaseResult {
	ref := payload.(*clean.Reference)
	flags, label := ref.Risks(c.Input)
	codes := make([]string, 0, len(flags))
	for _, f := range flags {
		codes = append(codes, f.Code)
	}
	var pass bool
	switch c.Expect {
	case expectBenign:
		pass = len(codes) == 0
	case expectFlagged:
		pass = len(codes) > 0
	default:
		pass = slices.Contains(codes, c.Expect)
	}
	r := result(pass, "未标出风险")
	if len(codes) > 0 {
		texts := make([]string, 0, len(codes))
		for _, code := range codes {
			texts = append(texts, riskText[code])
		}
		r.Output = "标出：" + strings.Join(texts, "、")
	}
	// The DGA model's confidence grades the benign and random-looking cases: the logistic of its logit margin over
	// the threshold, so a case passes exactly when its score is on the right side of 0.5.
	if label != "" && (c.Expect == expectBenign || c.Expect == "dga") {
		model := ref.Model()
		if logit, ok := model.Logit(label); ok {
			p := 1 / (1 + math.Exp(-float64(logit-model.Threshold)/65536))
			if c.Expect == expectBenign {
				p = 1 - p
			}
			r.Score = roundScore(p)
		}
	}
	return r
}

func init() { register(domainRiskDefinition()) }

func domainRiskDefinition() *definition {
	files := append([]string{"model.bin"}, clean.ReferenceFiles...)
	slices.Sort(files)
	benign := func(name, input string) Case {
		return Case{Name: name, Input: input, Required: true, Expect: expectBenign}
	}
	random := func(name, input string) Case {
		return Case{Name: name, Input: input, Required: true, Expect: "dga"}
	}
	return &definition{
		id: DomainRisk, title: "域名风险模型", kind: KindModel, builtinVersion: 1,
		notes:   "采集例外网络时，标出像随机生成、仿冒、拼写相近、跟踪和动态域名的名称。只在本机运行。",
		files:   files,
		builtin: builtinDomainRisk,
		load:    loadDomainRisk,
		cases: []Case{
			benign("常见网站不标风险", "www.google.com"),
			benign("常见国内网站不标风险", "www.baidu.com"),
			benign("普通银行域名不标风险", "api.mybank-online.com"),
			benign("普通商店域名不标风险", "shop.examplestore.net"),
			random("随机字母域名标为随机生成", "xk7qz9vbw2mtp4rj.com"),
			random("随机辅音串标为随机生成", "qzxkvbwmtprjlnhg.net"),
			random("随机字母数字混合标为随机生成", "q8x7zk2m9vplw4tr.org"),
		},
		checkCase: checkDomainRiskCase,
		run:       runDomainRisk,
		apply: func(payload any) {
			if payload == nil {
				clean.UseReference(nil)
				return
			}
			clean.UseReference(payload.(*clean.Reference))
		},
	}
}
