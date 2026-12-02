package train

import (
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// coverMaxDataLen is the largest cover dataLen on the synthetic 1452-byte
// path: the payload limit of a full envelope.
const coverMaxDataLen = cuventransport.MaxPayloadSize

// newFlowGap is the upstream silence after which the replay treats the next
// upstream packet as the first of a new inner flow (blunting candidates).
const newFlowGap = 500 * time.Millisecond

// WithCover returns workload with the cover envelopes the client's cover
// engine would add at level, for the size prior of the length channel
// (DESIGN12-U1: "the synthetic WireGuard workload with cover, keeper and
// gap-filler envelopes from the real core/cover planners").
//
// It calls the real planners (cover.PlanEpisode, cover.PlanBlunt, cover.AGF,
// cover.DataLen with cover.Sizes) on the workload's timeline, and charges the
// level's credit (Alpha per real byte, C0 to Cmax). It does not replay the
// per-second packet and byte caps, congestion checks, micro-burst pacing or
// the relay's own caps, and treats an upstream packet after newFlowGap of
// upstream silence as a new inner flow; the cover volume is therefore an
// approximation. Level cover.Off returns workload unchanged. Cover entries
// carry Kind cuventransport.Cover and their dataLen as Size.
func WithCover(workload Trace, level cover.Level, seed uint64) Trace {
	p := cover.Client(level, false, false)
	if p.Level == cover.Off {
		return append(Trace(nil), workload...)
	}
	r := cover.SeededRand(seed)
	epoch := time.Unix(0, 0)
	at := func(d time.Duration) time.Time { return epoch.Add(d) }
	var up, down cover.Sizes
	var agf *cover.AGF
	if p.AGF {
		agf = cover.NewAGF()
	}
	credit := float64(p.C0)
	out := make(Trace, 0, len(workload)*2)
	emit := func(t time.Duration, dir cuventransport.Direction, class cover.Class, mix cover.Mix, useMix bool) {
		sizes := &up
		if dir == Down {
			sizes = &down
		}
		c := class
		if useMix {
			c = mix.Class(r)
		}
		n := cover.DataLen(r, c, sizes, at(t), coverMaxDataLen)
		if n < 1 {
			return
		}
		wire := float64(n + envelopeOverhead)
		if credit < wire {
			return
		}
		credit -= wire
		out = append(out, Packet{Time: t, Dir: dir, Size: n, Kind: cuventransport.Cover})
	}
	request := func(t0 time.Duration, req cover.Request) {
		if req.Count <= 0 {
			return
		}
		for _, off := range cover.Offsets(r, req.Count, max(req.Window, time.Millisecond)) {
			emit(t0+req.Delay+off, Down, 0, req.Mix, true)
		}
	}
	var lastReal, lastUp, lastEpisode time.Duration = -time.Hour, -time.Hour, -time.Hour
	for _, pkt := range workload {
		out = append(out, pkt)
		if pkt.Kind != cuventransport.Data {
			continue
		}
		now := at(pkt.Time)
		credit = min(credit+float64(p.Alpha*float64(pkt.Size+envelopeOverhead)), float64(p.Cmax))
		if pkt.Dir == Down {
			down.Observe(now, pkt.Size)
			lastReal = pkt.Time
			continue
		}
		// The gap filler fires the dummies due before this packet.
		if agf != nil {
			for {
				d, ok := agf.Deadline()
				if !ok || !d.Before(now) || !agf.Fire(r, d) {
					break
				}
				emit(d.Sub(epoch), Up, cover.ClassReal, 0, false)
			}
		}
		if pkt.Time-lastReal >= p.IdleGap && pkt.Time-lastEpisode >= p.EpisodeSpacing {
			e := cover.PlanEpisode(r, p)
			for i, off := range e.Offsets {
				emit(pkt.Time+off, Up, e.Classes[i], 0, false)
			}
			request(pkt.Time, e.Request)
			lastEpisode = pkt.Time
		}
		if pkt.Time-lastUp >= newFlowGap && r.Float64() < p.BluntProbability {
			b := cover.PlanBlunt(r, p, 0, 0)
			for range b.Up {
				emit(pkt.Time+cover.Uniform(r, 0, b.UpWindow), Up, cover.BluntClass(r), 0, false)
			}
			request(pkt.Time, b.Request)
		}
		up.Observe(now, pkt.Size)
		if agf != nil {
			agf.Real(r, now)
		}
		lastReal, lastUp = pkt.Time, pkt.Time
	}
	sortTrace(out)
	return out
}

// EnvelopePrior counts the unpadded envelope lengths of one direction of a
// trace: the prior over true lengths the length channel is solved for. Data
// and cover entries both count (the size policy sees cover as Data of its
// dataLen); probes and other kinds are left out.
func EnvelopePrior(trace Trace, dir cuventransport.Direction) map[int]float64 {
	out := map[int]float64{}
	for _, p := range trace {
		if p.Dir != dir || (p.Kind != cuventransport.Data && p.Kind != cuventransport.Cover) {
			continue
		}
		out[max(p.Size, 1)+envelopeOverhead]++
	}
	return out
}

// LabPrior is the length channel's design prior for one direction: the
// synthetic WireGuard workload of the given seed and size with the cover of
// 关闭, 平衡 and 强 added, each level normalised and weighted equally. Weights
// sum to 1. It is synthetic: no user traffic is ever used.
func LabPrior(seed uint64, packets int, dir cuventransport.Direction) map[int]float64 {
	work := SyntheticWireGuardWorkload(seed, packets)
	out := map[int]float64{}
	levels := [...]cover.Level{cover.Off, cover.Balanced, cover.Strong}
	for i, level := range levels {
		counts := EnvelopePrior(WithCover(work, level, seed+uint64(i)), dir)
		var total float64
		for _, c := range counts {
			total += c
		}
		for size, c := range counts {
			out[size] += c / total / float64(len(levels))
		}
	}
	return out
}
