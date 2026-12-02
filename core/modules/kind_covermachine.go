package modules

import (
	"errors"
	"fmt"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The cover-machine module (DESIGN15 I5/I6, WP-KINDS): machines.cmr is a client set of Cuven Machine Runtime
// machines (cover.Set's canonical encoding). The compiled validator checks it at load; the engine keeps the budget,
// the caps, the keepers and the delay line, which no module can change. A module's machines run only in tunnels
// opened while 新掩护机器（实验性） is on (wg.EnableCoverMachines), and never on a constrained path; otherwise
// the built-in machines v1 run.
//
// Cases run the set on the synthetic trace of cover.Simulate (Case.Trace: seed, packets, limit):
//   - "overhead": at 强, the dummies plus requested downstream envelopes per real packet stay at most Limit;
//   - "deterministic": a second run with the same seed schedules exactly the same events.

const (
	coverMachineFile = "machines.cmr"
	// coverOverheadLimit is the built-in cases' bound: about 1.25 times what the built-in machines v1 ask for on
	// the bench trace at 强 (2.4 per real packet), so a module never asks for much more than today.
	coverOverheadLimit = 3.0
	minCoverPackets    = 1000
	maxCoverPackets    = 50000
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
	case expectOverhead, expectDeterministic:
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
	r := cover.Simulate(set, t.Seed, t.Envelopes, cover.ProfileStrong)
	perPacket := float64(r.Dummies+r.Requested) / float64(max(r.Real, 1))
	switch c.Expect {
	case expectOverhead:
		return result(perPacket <= t.Limit, fmt.Sprintf("每个真实包附加 %.2f 个掩护包", perPacket))
	case expectDeterministic:
		again := cover.Simulate(set, t.Seed, t.Envelopes, cover.ProfileStrong)
		same := again.Digest == r.Digest
		output := "同一种子两次调度一致"
		if !same {
			output = "同一种子两次调度不同"
		}
		return result(same, output)
	}
	return result(false, "未知用例")
}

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
			{Name: "掩护开销不超过内置机器的 1.25 倍", Input: "强，合成流量 20000 包", Required: true, Expect: expectOverhead,
				Trace: &TraceCase{Seed: 1, Envelopes: 20000, Limit: coverOverheadLimit}},
			{Name: "同一种子调度可复现", Input: "强，合成流量 5000 包", Required: true, Expect: expectDeterministic,
				Trace: &TraceCase{Seed: 2, Envelopes: 5000}},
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
