package modules

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
)

// Shaper case expectations. Each runs the model on a synthetic trace (Case.Trace). The cases judge the model file, so
// they run the bare network at the true sizes (shaping.Simulator.TargetSize, as the trainer evaluates it). In the
// tunnel shaping.Neural asks the same network at the default bucket draw and never goes below that draw (the interim
// floor, identical for every version), which adds padding: on these traces about 29 % of the unpadded bytes against
// the bare network's 18-20 %. The overhead case judges the bare network (a published case may hold it to 25 %) and
// also reports the upstream padding the tunnel actually adds, so the figure shown is not mistaken for the cost.
//   - "bounds": every size lies within the envelope's [minWire, maxWire];
//   - "deterministic": a second run with the same seed chooses the same sizes;
//   - "finite": the network never produces an unusable output (which would hand the envelope to the bucket draw);
//   - "overhead": the bare network's padding adds at most Trace.Limit of the unpadded bytes; the output also gives
//     the padding of the trace's upstream envelopes with the floor, as the tunnel pads them (flooredUpstreamOverhead);
//   - "padding": at least Trace.Limit of the envelopes that have room are padded by the bare network. (In the tunnel
//     the floor already pads every envelope at least as the default policy does.)
const (
	expectBounds        = "bounds"
	expectDeterministic = "deterministic"
	expectFinite        = "finite"
	expectOverhead      = "overhead"
	expectPadding       = "padding"

	minTraceEnvelopes = 100
	maxTraceEnvelopes = 20000
	// validationEnvelopes is the length of the trace the bounds check runs on every candidate.
	validationEnvelopes = 3000
	validationSeed      = 0x6375_7665_6e31 // "cuven1"
)

// v3Overhead is what a version 3 envelope adds to its payload.
const v3Overhead = cuventransport.MaxDatagramSize - cuventransport.MaxPayloadSize

// envelope is one size decision of a synthetic trace.
type envelope struct {
	direction        cuventransport.Direction
	kind             cuventransport.Kind
	minWire, maxWire int
	at               time.Duration
}

// syntheticTrace returns n envelopes from a seeded generator written for these checks: bursts of WireGuard data
// (TCP acknowledgements, small and medium packets, full 1280-byte packets) in both directions with idle gaps
// between bursts, keepalives, handshakes and probes, and some envelopes with a lowered maxWire. It is not a
// recording of any application; it exercises every input class of the model.
func syntheticTrace(seed uint64, n int) []envelope {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "cuven-modules-shaper-trace")
	r := mathrand.New(mathrand.NewChaCha8(key))
	const wgData = 32 // WireGuard transport header and tag
	out := make([]envelope, 0, n)
	var at time.Duration
	burst := 0
	for len(out) < n {
		if burst == 0 {
			at += time.Duration(50+r.IntN(3000)) * time.Millisecond
			burst = 5 + r.IntN(60)
		}
		burst--
		at += time.Duration(r.IntN(5000)) * time.Microsecond
		e := envelope{direction: cuventransport.ServerToClient, kind: cuventransport.Data, maxWire: cuventransport.MaxDatagramSize, at: at}
		if r.IntN(10) < 4 {
			e.direction = cuventransport.ClientToServer
		}
		var payload int
		switch x := r.IntN(100); {
		case x < 2:
			// A probe and its acknowledgement carry a token.
			e.kind = cuventransport.Probe
			if e.direction == cuventransport.ServerToClient {
				e.kind = cuventransport.ProbeAck
			}
			payload = cuventransport.TokenSize
		case x < 4:
			payload = wgData // keepalive
		case x < 5:
			payload = []int{148, 92}[r.IntN(2)] // handshake
		case x < 35:
			payload = wgData + 40 + 20*r.IntN(2) // TCP acknowledgement, IPv4 or IPv6
		case x < 55:
			payload = wgData + 60 + r.IntN(240)
		case x < 70:
			payload = wgData + 300 + r.IntN(700)
		default:
			payload = wgData + 1280
		}
		e.minWire = payload + v3Overhead
		if r.IntN(10) == 0 {
			e.maxWire = min(e.minWire+r.IntN(200), cuventransport.MaxDatagramSize)
		}
		out = append(out, e)
	}
	return out
}

// shaperRun is a model's choices over a trace.
type shaperRun struct {
	sizes      []int
	violations int // sizes outside [minWire, maxWire]
	unusable   int // envelopes with room that the network could not size
	room       int // envelopes with room to pad
	padded     int // envelopes with room that were padded
	base, pad  int // unpadded bytes and padding bytes
}

func simulate(m *shaping.Model, trace []envelope, seed uint64) (shaperRun, error) {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "cuven-modules-shaper-sampling")
	sim, err := shaping.NewSimulator(m, key)
	if err != nil {
		return shaperRun{}, err
	}
	run := shaperRun{sizes: make([]int, len(trace))}
	for i, e := range trace {
		size, ok := sim.TargetSize(e.direction, e.kind, e.minWire, e.maxWire, e.at)
		run.sizes[i] = size
		run.base += e.minWire
		if size < e.minWire || size > e.maxWire {
			run.violations++
			continue
		}
		run.pad += size - e.minWire
		if e.maxWire > e.minWire {
			run.room++
			if !ok {
				run.unusable++
			} else if size > e.minWire {
				run.padded++
			}
		}
	}
	return run, nil
}

// flooredUpstreamOverhead replays the trace's upstream envelopes as the tunnel sizes them, the network with the interim
// floor (shaping.Simulator.FlooredSize), and returns their padding as a fraction of their unpadded bytes. The tunnel
// shapes only upstream; the relay pads downstream envelopes with buckets.
func flooredUpstreamOverhead(m *shaping.Model, trace []envelope, seed uint64) (float64, bool) {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "cuven-modules-shaper-floored")
	sim, err := shaping.NewSimulator(m, key)
	if err != nil {
		return 0, false
	}
	var pad, base int
	for _, e := range trace {
		if e.direction != cuventransport.ClientToServer {
			continue
		}
		size, _ := sim.FlooredSize(e.direction, e.minWire, e.maxWire) // never below minWire
		pad += size - e.minWire
		base += e.minWire
	}
	if base == 0 {
		return 0, false
	}
	return float64(pad) / float64(base), true
}

func loadShaper(files map[string][]byte) (any, error) {
	m, err := shaping.LoadModel(bytes.NewReader(files["model.json"]))
	if err != nil {
		return nil, ErrFormat.with("model.json：" + err.Error())
	}
	if err := checkShaperBounds(m); err != nil {
		return nil, err
	}
	return m, nil
}

// checkShaperBounds runs the model on the validation trace twice: every size must lie within the envelope bounds
// and the second run must repeat the first.
func checkShaperBounds(m *shaping.Model) error {
	trace := syntheticTrace(validationSeed, validationEnvelopes)
	first, err := simulate(m, trace, validationSeed)
	if err != nil {
		return ErrFormat.with(err.Error())
	}
	if first.violations > 0 {
		return ErrBounds.with("报文大小超出信封范围")
	}
	second, _ := simulate(m, trace, validationSeed)
	for i := range first.sizes {
		if first.sizes[i] != second.sizes[i] {
			return ErrBounds.with("同一种子的结果不一致")
		}
	}
	return nil
}

func checkShaperCase(c Case) error {
	if c.Window != nil || c.Trace == nil {
		return errors.New("需要 trace")
	}
	t := c.Trace
	if t.Envelopes < minTraceEnvelopes || t.Envelopes > maxTraceEnvelopes {
		return fmt.Errorf("envelopes 应在 %d–%d 之间", minTraceEnvelopes, maxTraceEnvelopes)
	}
	switch c.Expect {
	case expectBounds, expectDeterministic, expectFinite:
		if t.Limit != 0 {
			return errors.New("这个 expect 不用 limit")
		}
	case expectOverhead:
		if !(t.Limit > 0 && t.Limit <= 2) {
			return errors.New("overhead 的 limit 应在 (0, 2] 之间")
		}
	case expectPadding:
		if !(t.Limit >= 0 && t.Limit <= 1) {
			return errors.New("padding 的 limit 应在 [0, 1] 之间")
		}
	default:
		return fmt.Errorf("未知的 expect %q", c.Expect)
	}
	return nil
}

func runShaper(payload any, c Case) CaseResult {
	m := payload.(*shaping.Model)
	t := c.Trace
	trace := syntheticTrace(t.Seed, t.Envelopes)
	run, err := simulate(m, trace, t.Seed)
	if err != nil {
		return result(false, "模型无法加载")
	}
	share := func(part, whole int) float64 {
		if whole == 0 {
			return 0
		}
		return float64(part) / float64(whole)
	}
	switch c.Expect {
	case expectBounds:
		r := result(run.violations == 0, fmt.Sprintf("%d 个报文中 %d 个越界", len(trace), run.violations))
		r.Score = roundScore(1 - share(run.violations, len(trace)))
		return r
	case expectDeterministic:
		again, _ := simulate(m, trace, t.Seed)
		same := 0
		for i := range run.sizes {
			if run.sizes[i] == again.sizes[i] {
				same++
			}
		}
		r := result(same == len(trace), fmt.Sprintf("两次结果 %d/%d 相同", same, len(trace)))
		r.Score = roundScore(share(same, len(trace)))
		return r
	case expectFinite:
		r := result(run.unusable == 0, fmt.Sprintf("%d 个报文无法由模型决定", run.unusable))
		r.Score = roundScore(1 - share(run.unusable, run.room))
		return r
	case expectOverhead:
		overhead := share(run.pad, run.base)
		text := fmt.Sprintf("网络本身额外流量 %.1f%%，上限 %.0f%%", overhead*100, t.Limit*100)
		if floored, ok := flooredUpstreamOverhead(m, trace, t.Seed); ok {
			text += fmt.Sprintf("；隧道只整形上行，加上填充下限后上行额外流量 %.1f%%", floored*100)
		}
		r := result(overhead <= t.Limit, text)
		r.Score = roundScore(max(0, 1-overhead/(2*t.Limit)))
		return r
	default: // expectPadding
		padded := share(run.padded, run.room)
		r := result(padded >= t.Limit, fmt.Sprintf("%.0f%% 的报文经过填充，下限 %.0f%%", padded*100, t.Limit*100))
		r.Score = roundScore(padded)
		return r
	}
}

func init() { register(shaperDefinition()) }

func shaperDefinition() *definition {
	trace := func(name, expect string, seed uint64, envelopes int, limit float64) Case {
		return Case{Name: name, Input: fmt.Sprintf("合成流量 %d 个报文，种子 %d", envelopes, seed), Required: true,
			Expect: expect, Trace: &TraceCase{Seed: seed, Envelopes: envelopes, Limit: limit}}
	}
	return &definition{
		id: Shaper, title: "神经网络流量整形模型", kind: KindModel, builtinVersion: 1,
		notes:     "实验性：先按默认桶填充选出每个报文的大小，再由小型神经网络决定是否在此基础上加大，报文不会小于默认填充；不改变时序和包数，效果未经验证。",
		files:     []string{"model.json"},
		extension: true,
		builtin: func() (any, error) {
			m, err := shaping.DefaultModel()
			if err != nil {
				return nil, err
			}
			return m, nil
		},
		load: loadShaper,
		cases: []Case{
			trace("报文大小不越界", expectBounds, 1, 4000, 0),
			trace("同一种子结果一致", expectDeterministic, 2, 2000, 0),
			trace("没有数值故障", expectFinite, 3, 4000, 0),
			trace("额外流量不超过 50%", expectOverhead, 4, 4000, 0.5),
			trace("确实在填充报文", expectPadding, 5, 4000, 0.25),
		},
		checkCase: checkShaperCase,
		run:       runShaper,
		apply: func(payload any) {
			if payload == nil {
				_ = shaping.UseModel(nil)
				return
			}
			if shaping.UseModel(payload.(*shaping.Model)) != nil {
				// Unreachable: the payload passed shaping.LoadModel. The embedded model is the safe choice.
				_ = shaping.UseModel(nil)
			}
		},
	}
}
