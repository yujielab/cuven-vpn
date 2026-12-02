//go:build advlab

package advlab

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/scorecard"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// BaselineSeed fixes every random choice of Baseline.
const BaselineSeed = 20261202

// Baseline computes the scorecard rows that can run in a Linux container with no lab device (DESIGN15 §6.6). Every
// row is deterministic for BaselineSeed. Rows from lab captures, device traces and the other lanes' suites join
// as those land; they never replace these.
func Baseline() (*scorecard.Card, error) {
	card := &scorecard.Card{Label: scorecard.LabLabel}
	features := classify.Concat(classify.CUMUL, classify.Bursts, classify.Flow, classify.Opening)

	// The oracle of the oracle (DESIGN14 P0): one model's halves are indistinguishable by every classifier.
	browse := classify.Synthesize(classify.SynthBrowse, 200, BaselineSeed)
	for _, name := range []string{"logistic", "stumps"} {
		r, err := classify.CrossValidate(classify.Samples(features, browse[:100], browse[100:]), classify.Battery[name],
			5, 500, BaselineSeed)
		if err != nil {
			return nil, err
		}
		card.Add(scorecard.Row{ID: "classify/oracle/same-model-halves/" + name, Component: "WP-LAB",
			Metric: "cross-validated AUC between two disjoint halves of one synthetic model (known same)",
			Better: scorecard.Lower, Threshold: 0.6, Margin: (r.Hi - r.Lo) / 2, Value: r.AUC, Lo: r.Lo, Hi: r.Hi,
			N: r.N, Seed: BaselineSeed})
	}
	// ... and different models are told apart by the battery's best.
	for _, other := range []string{classify.SynthBulk, classify.SynthTunnel} {
		name, r, err := classify.Best(classify.Samples(features, browse[:100], classify.Synthesize(other, 100, BaselineSeed+1)),
			5, 500, BaselineSeed)
		if err != nil {
			return nil, err
		}
		card.Add(scorecard.Row{ID: "classify/oracle/different-models/" + other, Component: "WP-LAB",
			Metric: "best cross-validated AUC, synthetic browse vs " + other + " (known different; model " + name + ")",
			Better: scorecard.Higher, Threshold: 0.99, Margin: 0.005, Value: r.AUC, Lo: r.Lo, Hi: r.Hi, N: r.N,
			Seed: BaselineSeed})
	}

	// The impairment library's accuracy: a paced flow at the bottleneck rate gets the rate.
	link := emulate.NewLink(emulate.Config{RateBps: 20_000_000}, BaselineSeed)
	start := time.Unix(0, 0)
	var last time.Time
	f := emulate.Flow{Proto: emulate.UDP, Client: netip.MustParseAddrPort("192.0.2.1:1"),
		Server: netip.MustParseAddrPort("198.51.100.1:443")}
	for i := range 2000 {
		at, _ := link.Process(start.Add(time.Duration(i)*500*time.Microsecond), emulate.Packet{Size: 1250, Flow: f})
		last = at
	}
	got := float64(2000*1250*8) / last.Sub(start).Seconds()
	card.Add(scorecard.Row{ID: "emulate/rate-error", Component: "WP-LAB",
		Metric: "relative error of a paced flow's throughput through a 20 Mbit/s bottleneck",
		Better: scorecard.Lower, Threshold: 0.01, Margin: 0.001, Value: math.Abs(got-20e6) / 20e6, Seed: BaselineSeed})

	// Cuven today, size only: v3 envelopes (DefaultSizePolicy) carrying the synthetic browse model's packets, vs the
	// model's own sizes. A tracked figure (noGate): later size work (D12-U1, D14-P5) must not make it worse.
	codec, err := cuventransport.NewCodec(bytes.Repeat([]byte{7}, cuventransport.KeySize))
	if err != nil {
		return nil, err
	}
	var cuven []*trace.Trace
	for _, t := range classify.Synthesize(classify.SynthBrowse, 100, BaselineSeed+2) {
		c := &trace.Trace{Meta: t.Meta}
		c.Meta.Label = "cuven-v3-default"
		for _, r := range t.Records {
			payload := min(max(r.Size-cuventransport.Overhead, 1), cuventransport.MaxPayloadSize)
			dir := cuventransport.ClientToServer
			if r.Dir == trace.Down {
				dir = cuventransport.ServerToClient
			}
			env, err := codec.Seal(dir, cuventransport.Data, make([]byte, payload))
			if err != nil {
				return nil, fmt.Errorf("advlab: seal: %w", err)
			}
			r.Size = len(env)
			c.Records = append(c.Records, r)
		}
		cuven = append(cuven, c)
	}
	sizeOnly := func(t *trace.Trace) []float64 {
		h := make([]float64, 16)
		for _, r := range t.Records {
			h[min(r.Size/96, 15)]++
		}
		for i := range h {
			h[i] /= float64(max(len(t.Records), 1))
		}
		return h
	}
	name, r, err := classify.Best(classify.Samples(sizeOnly, cuven, browse[100:]), 5, 500, BaselineSeed)
	if err != nil {
		return nil, err
	}
	card.Add(scorecard.Row{ID: "cuven/size-only/v3-default-vs-synthetic-browse", Component: "D12-U1, D14-P5",
		Metric: "best size-histogram AUC, Cuven v3 default padding vs the synthetic browse model (model " + name + ")",
		Better: scorecard.Lower, NoGate: true, Margin: (r.Hi - r.Lo) / 2, Value: r.AUC, Lo: r.Lo, Hi: r.Hi, N: r.N,
		Seed: BaselineSeed})
	return card, card.Validate()
}
