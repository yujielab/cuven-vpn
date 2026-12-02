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
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

// Shaper case expectations. Each runs the model on a synthetic trace (Case.Trace):
//   - "bounds": every size lies within the envelope's [minWire, maxWire];
//   - "deterministic": a second run with the same seed chooses the same sizes;
//   - "finite": the network never produces an unusable output (which would hand the envelope to the default policy);
//   - "overhead": the padding adds at most Trace.Limit of the unpadded bytes;
//   - "padding": at least Trace.Limit of the envelopes that have room are padded, so a neural-shaping profile never
//     runs effectively unshaped.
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

// sizer chooses one envelope's size: ok is false when the policy could not decide it (the v1 network's unusable
// output).
type sizer func(e envelope) (size int, ok bool)

func simulate(m *shaping.Model, trace []envelope, seed uint64) (shaperRun, error) {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "cuven-modules-shaper-sampling")
	sim, err := shaping.NewSimulator(m, key)
	if err != nil {
		return shaperRun{}, err
	}
	return simulateWith(trace, func(e envelope) (int, bool) {
		return sim.TargetSize(e.direction, e.kind, e.minWire, e.maxWire, e.at)
	}), nil
}

// shaperChannel is a BoundsVersion 2 shaper payload: the provable channel's tables (DESIGN12 U1, core/shaping/channel)
// and their encoding.
type shaperChannel struct {
	file *channel.File
	data []byte
}

// simulateChannel runs a fresh channel policy over the trace: today's bucket draw, then the tables. The policy is
// seeded from crypto/rand, so sizes differ between runs; bounds and padding hold for every draw.
func simulateChannel(c *shaperChannel, trace []envelope) (shaperRun, error) {
	p, err := channel.New(c.file)
	if err != nil {
		return shaperRun{}, err
	}
	return simulateWith(trace, func(e envelope) (int, bool) {
		_, w := p.DrawAndChoose(e.direction, e.minWire, e.maxWire)
		return w, true
	}), nil
}

func simulateWith(trace []envelope, size sizer) shaperRun {
	run := shaperRun{sizes: make([]int, len(trace))}
	for i, e := range trace {
		size, ok := size(e)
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
	return run
}

func loadShaper(files map[string][]byte) (any, error) {
	if data, ok := files["channel.cvch"]; ok {
		// BoundsVersion 2: the channel's tables. Parse checks every row is a distribution over [draw, limit] in the
		// output alphabet and the budget rate within 0–12 %: by the data-processing argument this structural check is
		// the safety proof (never weaker than default padding, for any traffic).
		f, err := channel.Parse(data)
		if err != nil {
			return nil, ErrBounds.with("channel.cvch：" + err.Error())
		}
		c := &shaperChannel{file: f, data: data}
		run, err := simulateChannel(c, syntheticTrace(validationSeed, validationEnvelopes))
		if err != nil {
			return nil, ErrFormat.with(err.Error())
		}
		if run.violations > 0 {
			return nil, ErrBounds.with("报文大小超出信封范围")
		}
		return c, nil
	}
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
	t := c.Trace
	trace := syntheticTrace(t.Seed, t.Envelopes)
	if ch, ok := payload.(*shaperChannel); ok {
		return runChannel(ch, c, trace)
	}
	m := payload.(*shaping.Model)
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
		r := result(overhead <= t.Limit, fmt.Sprintf("额外流量 %.1f%%，上限 %.0f%%", overhead*100, t.Limit*100))
		r.Score = roundScore(max(0, 1-overhead/(2*t.Limit)))
		return r
	default: // expectPadding
		padded := share(run.padded, run.room)
		r := result(padded >= t.Limit, fmt.Sprintf("%.0f%% 的报文经过填充，下限 %.0f%%", padded*100, t.Limit*100))
		r.Score = roundScore(padded)
		return r
	}
}

// runChannel runs a case on channel tables. "deterministic" checks what is deterministic about a random channel:
// its encoding is canonical, so its digest is the same on every architecture; the other expectations run as for
// the v1 network, on a fresh policy.
func runChannel(ch *shaperChannel, c Case, trace []envelope) CaseResult {
	t := c.Trace
	if c.Expect == expectDeterministic {
		again, err := ch.file.Encode()
		same := err == nil && bytes.Equal(again, ch.data)
		digest := channel.Digest(ch.data)
		return result(same, fmt.Sprintf("表格摘要 %x", digest[:8]))
	}
	run, err := simulateChannel(ch, trace)
	if err != nil {
		return result(false, "表格无法加载")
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
	case expectFinite:
		return result(true, "表格总能给出大小（默认填充之上）")
	case expectOverhead:
		overhead := share(run.pad, run.base)
		r := result(overhead <= t.Limit, fmt.Sprintf("额外流量 %.1f%%（含默认填充），上限 %.0f%%", overhead*100, t.Limit*100))
		r.Score = roundScore(max(0, 1-overhead/(2*t.Limit)))
		return r
	default: // expectPadding
		padded := share(run.padded, run.room)
		r := result(padded >= t.Limit, fmt.Sprintf("%.0f%% 的报文经过填充，下限 %.0f%%", padded*100, t.Limit*100))
		r.Score = roundScore(padded)
		return r
	}
}

// channelProof is the shaper's proof claim on channel.cvch: every row is a post-processing of the default draw
// (support within [draw, limit], in the output alphabet), the budget rate within bounds. The device re-runs it
// (Parse) after authentication.
const channelProof = "post-processing of the default draw"

func checkChannelProof(data []byte) (string, error) {
	f, err := channel.Parse(data)
	if err != nil {
		return "", err
	}
	digest := channel.Digest(data)
	return fmt.Sprintf("%d tables, beta %d bp, digest %x", len(f.Tables), f.BetaBP, digest[:8]), nil
}

func init() { register(shaperDefinition()) }

func shaperDefinition() *definition {
	trace := func(name, expect string, seed uint64, envelopes int, limit float64) Case {
		return Case{Name: name, Input: fmt.Sprintf("合成流量 %d 个报文，种子 %d", envelopes, seed), Required: true,
			Expect: expect, Trace: &TraceCase{Seed: seed, Envelopes: envelopes, Limit: limit}}
	}
	return &definition{
		id: Shaper, title: "神经网络流量整形模型", kind: KindModel, builtinVersion: 1,
		notes: "实验性：由小型神经网络选择每个报文填充后的大小，不改变时序和总流量，效果未经验证。",
		files: []string{"model.json"},
		// BoundsVersion 2 (DESIGN12 U1, N8): the provable channel's tables replace the v1 network; apps before
		// minCore 2 keep the v1 package. A selector network (selector.cvnn) joins as an optional file when it ships.
		bounds:    2,
		filesV2:   []string{"channel.cvch"},
		proofs:    []proofRule{{file: "channel.cvch", claim: channelProof, check: checkChannelProof}},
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
			if ch, ok := payload.(*shaperChannel); ok {
				_ = shaping.UseModel(nil)
				if shaping.UseChannel(ch.data) != nil {
					// Unreachable: the payload passed channel.Parse. The built-in tables are the safe choice.
					_ = shaping.UseChannel(nil)
				}
				return
			}
			_ = shaping.UseChannel(nil)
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
