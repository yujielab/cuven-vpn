package modules

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/tinynn"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// throttleFile is the throttle module's params.json. Every field is required; units are in the names.
type throttleFile struct {
	SuspectLoss        float64 `json:"suspectLoss"`
	WindowSeconds      int64   `json:"windowSeconds"`
	DwellSeconds       int64   `json:"dwellSeconds"`
	TrialSeconds       int64   `json:"trialSeconds"`
	TrialGain          float64 `json:"trialGain"`
	VerdictBaseSeconds int64   `json:"verdictBaseSeconds"`
	VerdictMaxSeconds  int64   `json:"verdictMaxSeconds"`
	MinPackets         uint64  `json:"minPackets"`
	ShapedDelayMs      int64   `json:"shapedDelayMs"`
}

// throttleRuleFile is the throttle module's optional rule.json (BoundsVersion 2): the extra parameters of the
// re-tuned rule TR1 (DESIGN12 U3). Every field is required.
type throttleRuleFile struct {
	MinLost uint64 `json:"minLost"`
}

// throttlePlanFile is the throttle module's optional plan.json (BoundsVersion 2): the remedy table of DESIGN12 U8.
type throttlePlanFile struct {
	V     int                `json:"v"`
	Cells []throttlePlanCell `json:"cells"`
}

type throttlePlanCell struct {
	Class         string   `json:"class"`
	Gain          string   `json:"gain"`
	Order         []string `json:"order"`
	ReturnSeconds int64    `json:"returnSeconds"`
}

// minLostRange is the fixed range of rule.json's minLost (DESIGN12 §5).
const minLostMin, minLostMax = 5, 50

// Param is one throttle parameter with its allowed range, in display units, for ModulesList.
type Param struct {
	Key   string  `json:"key"`
	Title string  `json:"title"`
	Value float64 `json:"value"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
	Unit  string  `json:"unit"`
}

// throttleRange is a parameter's fixed range in display units and how to read the value.
type throttleRange struct {
	key, title, unit string
	min, max         float64
	value            func(wg.ThrottleParams) float64
}

func seconds(d time.Duration) float64 { return d.Seconds() }

// throttleRanges are the fixed ranges of SPEC11 §3.2. A module outside them is refused.
var throttleRanges = []throttleRange{
	{"suspectLoss", "可疑丢包率", "%", 1, 10, func(p wg.ThrottleParams) float64 { return p.SuspectLoss * 100 }},
	{"window", "评估窗口", "秒", 5, 30, func(p wg.ThrottleParams) float64 { return seconds(p.Window) }},
	{"dwell", "两次调整的间隔", "秒", 30, 600, func(p wg.ThrottleParams) float64 { return seconds(p.Dwell) }},
	{"trial", "TCP 对比时长", "秒", 10, 60, func(p wg.ThrottleParams) float64 { return seconds(p.Trial) }},
	{"trialGain", "TCP 需要快", "倍", 1.2, 3.0, func(p wg.ThrottleParams) float64 { return p.TrialGain }},
	{"verdictBase", "结论有效期", "分钟", 1, 30, func(p wg.ThrottleParams) float64 { return p.VerdictBase.Minutes() }},
	{"verdictMax", "结论最长有效期", "分钟", 10, 720, func(p wg.ThrottleParams) float64 { return p.VerdictMax.Minutes() }},
	{"minPackets", "最少包数", "个", 100, 5000, func(p wg.ThrottleParams) float64 { return float64(p.MinPackets) }},
	{"shapedDelay", "排队延迟阈值", "毫秒", 50, 500, func(p wg.ThrottleParams) float64 { return float64(p.ShapedDelay.Milliseconds()) }},
}

// checkThrottleBounds checks every parameter against its fixed range.
func checkThrottleBounds(p wg.ThrottleParams) error {
	for _, r := range throttleRanges {
		// The comparison is false for NaN.
		if v := r.value(p); !(v >= r.min-1e-9 && v <= r.max+1e-9) {
			return ErrBounds.withf("%s 应在 %g–%g %s 之间", r.title, r.min, r.max, r.unit)
		}
	}
	if p.VerdictMax < p.VerdictBase {
		return ErrBounds.with("结论最长有效期不能短于结论有效期")
	}
	return nil
}

// throttleParams returns p's parameters in display units; minLost (TR1) follows when a module sets it. The remedy
// plan is not listed: the controller does not read it until U8 lands, and the matrix shows only what is in effect.
func throttleParams(p wg.ThrottleParams) []Param {
	params := make([]Param, 0, len(throttleRanges)+1)
	for _, r := range throttleRanges {
		params = append(params, Param{Key: r.key, Title: r.title, Value: math.Round(r.value(p)*1000) / 1000, Min: r.min, Max: r.max, Unit: r.unit})
	}
	if p.MinLost > 0 {
		params = append(params, Param{Key: "minLost", Title: "最少丢包数", Value: float64(p.MinLost), Min: minLostMin, Max: minLostMax, Unit: "个"})
	}
	return params
}

func loadThrottle(files map[string][]byte) (any, error) {
	var f throttleFile
	if err := decodeStrict(files["params.json"], &f); err != nil {
		return nil, ErrFormat.with("params.json")
	}
	const maxSeconds = 1 << 32 // Keeps the conversions below far from overflow; the ranges are much narrower.
	for _, v := range []int64{f.WindowSeconds, f.DwellSeconds, f.TrialSeconds, f.VerdictBaseSeconds, f.VerdictMaxSeconds, f.ShapedDelayMs} {
		if v < 0 || v > maxSeconds {
			return nil, ErrBounds.with("时间参数无效")
		}
	}
	p := wg.ThrottleParams{
		SuspectLoss: f.SuspectLoss,
		Window:      time.Duration(f.WindowSeconds) * time.Second,
		Dwell:       time.Duration(f.DwellSeconds) * time.Second,
		Trial:       time.Duration(f.TrialSeconds) * time.Second,
		TrialGain:   f.TrialGain,
		VerdictBase: time.Duration(f.VerdictBaseSeconds) * time.Second,
		VerdictMax:  time.Duration(f.VerdictMaxSeconds) * time.Second,
		MinPackets:  f.MinPackets,
		ShapedDelay: time.Duration(f.ShapedDelayMs) * time.Millisecond,
	}
	if err := checkThrottleBounds(p); err != nil {
		return nil, err
	}
	if data, ok := files["rule.json"]; ok {
		var rule throttleRuleFile
		if err := decodeStrict(data, &rule); err != nil {
			return nil, ErrFormat.with("rule.json")
		}
		if rule.MinLost < minLostMin || rule.MinLost > minLostMax {
			return nil, ErrBounds.withf("最少丢包数应在 %d–%d 个之间", minLostMin, minLostMax)
		}
		p.MinLost = rule.MinLost
	}
	if data, ok := files["classifier.cvnn"]; ok {
		c, err := pathclass.LoadClassifier(data)
		if err != nil {
			return nil, ErrBounds.with("classifier.cvnn：" + err.Error())
		}
		p.Classifier = c
	}
	if data, ok := files["plan.json"]; ok {
		plan, err := decodeRemedyPlan(data)
		if err != nil {
			return nil, err
		}
		p.Plan = plan
		if err := p.CheckPlan(); err != nil {
			return nil, ErrBounds.withf("补救顺序表无效（%v）", err)
		}
	}
	return p, nil
}

func decodeRemedyPlan(data []byte) (*wg.RemedyPlan, error) {
	var f throttlePlanFile
	if err := decodeStrict(data, &f); err != nil || f.V != 1 || len(f.Cells) > wg.MaxPlanCells {
		return nil, ErrFormat.with("plan.json")
	}
	plan := &wg.RemedyPlan{Cells: make([]wg.RemedyCell, 0, len(f.Cells))}
	for _, c := range f.Cells {
		// Order lengths and return delays are bounded here, before RemedyPlan.check reads them.
		if len(c.Order) > 3 || c.ReturnSeconds < 0 || c.ReturnSeconds > 1<<32 {
			return nil, ErrBounds.with("补救顺序表无效")
		}
		cell := wg.RemedyCell{
			Class: wg.PathClass(c.Class), Gain: wg.GainLevel(c.Gain), Order: make([]wg.Remedy, 0, len(c.Order)),
			Return: time.Duration(c.ReturnSeconds) * time.Second,
		}
		for _, r := range c.Order {
			cell.Order = append(cell.Order, wg.Remedy(r))
		}
		plan.Cells = append(plan.Cells, cell)
	}
	return plan, nil
}

// classifierProof is the claim on classifier.cvnn: tinynn's load-time proofs (canonical encoding, caps, sign masks,
// the monotone suspect score, interval bounds, self-tests) pass for the throttle site over the window sketch. The
// device re-runs them (LoadClassifier) after authentication.
const classifierProof = "monotone suspect score over the window sketch"

func checkClassifierProof(data []byte) (string, error) {
	if _, err := pathclass.LoadClassifier(data); err != nil {
		return "", err
	}
	digest := tinynn.Digest(data)
	return fmt.Sprintf("digest %x", digest[:8]), nil
}

// EncodeThrottleRule returns the throttle module's rule.json with minLost, as the CLI and tests write it.
func EncodeThrottleRule(minLost uint64) ([]byte, error) {
	return encodeJSON(throttleRuleFile{MinLost: minLost})
}

// EncodeRemedyPlan returns plan as the throttle module's plan.json.
func EncodeRemedyPlan(plan *wg.RemedyPlan) ([]byte, error) {
	f := throttlePlanFile{V: 1, Cells: []throttlePlanCell{}}
	for _, c := range plan.Cells {
		cell := throttlePlanCell{Class: string(c.Class), Gain: string(c.Gain), Order: []string{}, ReturnSeconds: int64(c.Return / time.Second)}
		for _, r := range c.Order {
			cell.Order = append(cell.Order, string(r))
		}
		f.Cells = append(f.Cells, cell)
	}
	return encodeJSON(f)
}

// EncodeThrottleParams returns p as the throttle module's params.json, as the CLI and tests write it.
func EncodeThrottleParams(p wg.ThrottleParams) ([]byte, error) {
	return encodeJSON(throttleFile{
		SuspectLoss:        p.SuspectLoss,
		WindowSeconds:      int64(p.Window / time.Second),
		DwellSeconds:       int64(p.Dwell / time.Second),
		TrialSeconds:       int64(p.Trial / time.Second),
		TrialGain:          p.TrialGain,
		VerdictBaseSeconds: int64(p.VerdictBase / time.Second),
		VerdictMaxSeconds:  int64(p.VerdictMax / time.Second),
		MinPackets:         p.MinPackets,
		ShapedDelayMs:      p.ShapedDelay.Milliseconds(),
	})
}

// Throttle case expectations.
const (
	expectClean     = "clean"     // the window is not suspect
	expectSuspect   = "suspect"   // the window is suspect
	expectLoss      = "loss"      // the window is suspect for its loss (a new source port may follow)
	expectNoMigrate = "noMigrate" // the window is not suspect for loss (no new source port)
)

func checkThrottleCase(c Case) error {
	if c.Trace != nil || c.Window == nil {
		return errors.New("需要 window")
	}
	switch c.Expect {
	case expectClean, expectSuspect, expectLoss, expectNoMigrate:
	default:
		return fmt.Errorf("未知的 expect %q", c.Expect)
	}
	w := c.Window
	const maxCount, maxRTT = 1 << 30, 60_000
	if w.Sent > maxCount || w.Received > maxCount || w.Lost > w.Sent || w.Missing > maxCount ||
		w.SRTTMs < 0 || w.SRTTMs > maxRTT || w.MinRTTMs < 0 || w.MinRTTMs > maxRTT {
		return errors.New("window 无效")
	}
	return nil
}

// throttleWindowLength is the length of every throttle case's window.
const throttleWindowLength = 10 * time.Second

func runThrottle(payload any, c Case) CaseResult {
	p := payload.(wg.ThrottleParams)
	w := c.Window
	v := wg.AssessWindow(p, wg.WindowSample{
		PacketsSent: w.Sent, PacketsLost: w.Lost, PacketsReceived: w.Received, PacketsMissing: w.Missing,
		Bytes: (w.Sent + w.Received) * 1200,
		SRTT:  time.Duration(w.SRTTMs) * time.Millisecond, MinRTT: time.Duration(w.MinRTTMs) * time.Millisecond,
		Elapsed: throttleWindowLength,
	})
	var pass bool
	switch c.Expect {
	case expectClean:
		pass = !v.Suspect
	case expectSuspect:
		pass = v.Suspect
	case expectLoss:
		pass = v.Loss
	case expectNoMigrate:
		pass = !v.Loss
	}
	output := "正常"
	switch {
	case v.Loss:
		output = "可疑：丢包，会先换端口"
	case v.Suspect:
		output = "可疑：排队延迟，不换端口"
	}
	return result(pass, output)
}

func init() { register(throttleDefinition()) }

func throttleDefinition() *definition {
	return &definition{
		id: Throttle, title: "限速检测参数", kind: KindParams, builtinVersion: 1,
		notes: "判断运营商是否限速 QUIC，以及何时换端口或改用 TCP 比较的阈值。",
		files: []string{"params.json"},
		// BoundsVersion 2: rule.json (TR1's minLost), plan.json (U8's remedy table) and classifier.cvnn (U3, EXP: the
		// throttle shadow's candidate) are optional; DESIGN15's hop parameters join here when their lane lands.
		bounds:    2,
		optional:  []string{"classifier.cvnn", "plan.json", "rule.json"},
		proofs:    []proofRule{{file: "classifier.cvnn", claim: classifierProof, check: checkClassifierProof}},
		extension: true,
		builtin:   func() (any, error) { return wg.DefaultThrottleParams(), nil },
		load:      loadThrottle,
		cases: []Case{
			{Name: "干净的路径不判为可疑", Input: "丢包 0.1%，RTT 40 ms（最低 38 ms）", Required: true, Expect: expectClean,
				Window: &WindowCase{Sent: 10000, Lost: 10, Received: 10000, Missing: 10, SRTTMs: 40, MinRTTMs: 38}},
			{Name: "3% 丢包判为可疑", Input: "上行丢包 3%，RTT 40 ms（最低 38 ms）", Required: true, Expect: expectLoss,
				Window: &WindowCase{Sent: 10000, Lost: 300, Received: 10000, SRTTMs: 40, MinRTTMs: 38}},
			{Name: "只有排队延迟时不换端口", Input: "没有丢包，RTT 400 ms（最低 40 ms）", Required: true, Expect: expectNoMigrate,
				Window: &WindowCase{Sent: 10000, Received: 10000, SRTTMs: 400, MinRTTMs: 40}},
		},
		checkCase: checkThrottleCase,
		run:       runThrottle,
		apply: func(payload any) {
			if payload == nil {
				wg.UseThrottle(nil)
				return
			}
			p := payload.(wg.ThrottleParams)
			wg.UseThrottle(&p)
		},
	}
}
