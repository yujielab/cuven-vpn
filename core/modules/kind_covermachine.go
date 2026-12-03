package modules

import (
	"errors"
	"fmt"
	"math"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The cover-machine module (DESIGN15 I5/I6, WP-KINDS): machines.cmr is a client set of Cuven Machine Runtime
// machines (cover.Set's canonical encoding). The compiled validator checks it at load; the engine keeps the budget,
// the caps, the keepers and the delay line, which no module can change. A module's machines run only in tunnels
// opened while 新掩护机器（实验性） is on (wg.EnableCoverMachines), and schedule nothing on a constrained path
// (cover they scheduled before still leaves, within the budget); otherwise the built-in machines v1 run.
//
// Cases run the set on the synthetic trace of cover.Simulate (Case.Trace: first seed, packets, limit), averaged over
// coverCaseSeeds consecutive seeds so no single trace can be tuned against:
//   - "overhead": at 强, the dummies plus requested downstream envelopes per real packet stay at most Limit;
//   - "overheadBalanced": the same at 平衡.
//
// The runs share one scheduling budget, ceil(Limit × packets × 8) + 1, and each stops once the machines made more
// than 64 budgeted draws per packet (cover.SimulateBounded); either stop fails the case with its own output.

const (
	coverMachineFile = "machines.cmr"
	// expectOverheadBalanced is the overhead case at 平衡.
	expectOverheadBalanced = "overheadBalanced"
	// coverCaseSeeds is how many consecutive seeds a case averages.
	coverCaseSeeds = 8
	// coverOverheadLimit and coverOverheadLimitBalanced are the built-in cases' bounds: 1.25 times what the
	// built-in machines v1 ask for on the bench at 强 (2.77 per real packet on average over 8-seed means of seeds
	// 1–200, at most 2.92) and at 平衡 (0.556, at most 0.590), so a module never asks for much more than today.
	coverOverheadLimit         = 3.5
	coverOverheadLimitBalanced = 0.7
	minCoverPackets            = 1000
	maxCoverPackets            = 50000
)

func loadCoverMachines(files map[string][]byte) (any, error) {
	data := files[coverMachineFile]
	if len(data) > 64<<10 {
		return nil, ErrTooLarge.with(coverMachineFile)
	}
	set, err := cover.ParseSet(data)
	if err != nil {
		return nil, ErrBounds.with(coverMachineFile)
	}
	if set.Side != cover.SideClient || len(set.Machines) == 0 {
		return nil, ErrBounds.with("只接受客户端掩护机器")
	}
	return &set, nil
}

// EncodeCoverMachines returns set as the module's machines.cmr, as the CLI and tests write it.
func EncodeCoverMachines(set *cover.Set) ([]byte, error) { return set.Encode() }

func checkCoverMachineCase(c Case) error {
	if c.Window != nil || c.Trace == nil {
		return errors.New("需要 trace")
	}
	switch c.Expect {
	case expectOverhead, expectOverheadBalanced:
	default:
		return fmt.Errorf("未知的 expect %q", c.Expect)
	}
	if t := c.Trace; t.Envelopes < minCoverPackets || t.Envelopes > maxCoverPackets || !(t.Limit >= 0 && t.Limit <= 100) {
		return errors.New("trace 无效")
	}
	return nil
}

func runCoverMachines(payload any, c Case) CaseResult {
	set := payload.(*cover.Set)
	t := c.Trace
	profile := cover.ProfileStrong
	if c.Expect == expectOverheadBalanced {
		profile = cover.ProfileBalanced
	}
	// The runs share one budget, the most the limit allows over all of them, so a set that asks for much more
	// stops early instead of costing the extension minutes of CPU.
	budget := int(math.Ceil(t.Limit*float64(t.Envelopes)*coverCaseSeeds)) + 1
	var perPacket float64
	for k := range uint64(coverCaseSeeds) {
		if budget <= 0 {
			// The runs so far already used the whole budget: the average is over the limit.
			return result(false, coverOverBudget)
		}
		r := cover.SimulateBounded(set, t.Seed+k, t.Envelopes, profile, budget)
		switch {
		case r.WorkExceeded:
			return result(false, coverOverWork)
		case r.Truncated:
			return result(false, coverOverBudget)
		}
		budget -= r.Dummies + r.Requested
		perPacket += float64(r.Dummies+r.Requested) / float64(max(r.Real, 1))
	}
	perPacket /= coverCaseSeeds
	return result(perPacket <= t.Limit, fmt.Sprintf("每个真实包平均附加 %.2f 个掩护包", perPacket))
}

// Case outputs of a run stopped early.
const (
	coverOverBudget = "掩护开销超出上限，已提前停止"
	coverOverWork   = "掩护机器的计算量超出上限，已提前停止"
)

// coverMachineDefinition is registered (register, from init) once the lead publishes the signed v1 package
// modules/packages/cover-machine-1.json in a signing session (ROADMAP16 R-02), as X10 does for fingerprint. Until
// then the kind is complete and tested but not offered, and the built-in machines v1 run.

func coverMachineDefinition() *definition {
	return &definition{
		id: CoverMachine, title: "掩护流量机器", kind: KindParams, builtinVersion: 1,
		notes:     "决定何时发送掩护流量的小程序（实验性：仅在开启「新掩护机器」后使用；预算、上限和延迟由固定引擎控制）。",
		files:     []string{coverMachineFile},
		extension: true,
		builtin:   func() (any, error) { return cover.BuiltinClient(), nil },
		load:      loadCoverMachines,
		cases: []Case{
			{Name: "强：掩护开销不超过内置机器的 1.25 倍", Input: "强，8 段合成流量，每段 20000 包", Required: true,
				Expect: expectOverhead, Trace: &TraceCase{Seed: 1001, Envelopes: 20000, Limit: coverOverheadLimit}},
			{Name: "平衡：掩护开销不超过内置机器的 1.25 倍", Input: "平衡，8 段合成流量，每段 20000 包", Required: true,
				Expect: expectOverheadBalanced, Trace: &TraceCase{Seed: 2001, Envelopes: 20000, Limit: coverOverheadLimitBalanced}},
		},
		checkCase: checkCoverMachineCase,
		run:       runCoverMachines,
		apply: func(payload any) {
			set, _ := payload.(*cover.Set)
			if set == cover.BuiltinClient() {
				set = nil
			}
			wg.UseCoverMachines(set)
		},
	}
}
