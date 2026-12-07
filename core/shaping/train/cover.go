package train

import (
	"slices"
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
// (DESIGN12-U1).
//
// It calls the real planners (cover.PlanEpisode, cover.PlanBlunt,
// cover.Events, cover.AGF, cover.DataLen with cover.Sizes) on the workload's
// timeline. Like the client, it ignores WireGuard keepalives and handshake
// messages (types 1-3; decision (b): they are not real data, so they start
// no episode and feed no size histogram), starts an episode on real data in
// either direction after IdleGap, and charges the level's credit (Alpha per
// real byte, C0 to Cmax). It is an approximation, and differs from the
// client in these ways: credit is charged and earned on unpadded bytes, not
// padded wire bytes; a request's downstream envelopes are charged one by one
// as they are emitted rather than reserved up front; the per-second packet,
// byte and blunting caps, congestion checks, micro-burst pacing, the connect
// episode, the relay's caps and the carrier keepers are not replayed; and an
// upstream packet after newFlowGap of upstream silence stands for a new inner
// flow. Level cover.Off returns workload unchanged. Cover entries carry Kind
// cuventransport.Cover and their dataLen as Size.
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
	emit := func(t time.Duration, dir cuventransport.Direction, class cover.Class) {
		sizes := &up
		if dir == Down {
			sizes = &down
		}
		n := cover.DataLen(r, class, sizes, at(t), coverMaxDataLen)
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
	// schedule emits upstream events and the downstream envelopes of the
	// request attached to them.
	schedule := func(t0 time.Duration, events []cover.Event) {
		for _, e := range events {
			t := e.At.Sub(epoch)
			emit(t, Up, e.Class)
			if req := e.Request; req.Count > 0 {
				for _, off := range cover.Offsets(r, req.Count, max(req.Window, time.Millisecond)) {
					emit(t+req.Delay+off, Down, req.Mix.Class(r))
				}
			}
		}
	}
	lastReal, lastUp, lastEpisode := -time.Hour, -time.Hour, -time.Hour
	for _, pkt := range workload {
		out = append(out, pkt)
		if pkt.Kind != cuventransport.Data {
			continue
		}
		now := at(pkt.Time)
		credit = min(credit+float64(p.Alpha*float64(pkt.Size+envelopeOverhead)), float64(p.Cmax))
		if notRealData(pkt.Size) {
			continue // the client ignores keepalives and handshakes
		}
		if pkt.Time-lastReal >= p.IdleGap && pkt.Time-lastEpisode >= p.EpisodeSpacing {
			e := cover.PlanEpisode(r, p)
			schedule(pkt.Time, cover.Events(r, now, e.Offsets, e.Classes, e.Request))
			lastEpisode = pkt.Time
		}
		lastReal = pkt.Time
		if pkt.Dir == Down {
			down.Observe(now, pkt.Size)
			continue
		}
		// The gap filler fires the dummies due before this packet.
		if agf != nil {
			for {
				d, ok := agf.Deadline()
				if !ok || !d.Before(now) || !agf.Fire(r, d) {
					break
				}
				emit(d.Sub(epoch), Up, cover.ClassReal)
			}
		}
		if pkt.Time-lastUp >= newFlowGap && r.Float64() < p.BluntProbability {
			b := cover.PlanBlunt(r, p, 0, 0)
			offsets := make([]time.Duration, b.Up)
			classes := make([]cover.Class, b.Up)
			for i := range offsets {
				offsets[i] = cover.Uniform(r, 0, b.UpWindow)
				classes[i] = cover.BluntClass(r)
			}
			slices.Sort(offsets)
			schedule(pkt.Time, cover.Events(r, now, offsets, classes, b.Request))
		}
		up.Observe(now, pkt.Size)
		if agf != nil {
			agf.Real(r, now)
		}
		lastUp = pkt.Time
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

// notRealData reports whether a WireGuard UDP payload of size bytes is a
// keepalive or a handshake message (initiation 148, response 92, cookie reply
// 64): transport messages are 32 plus a multiple of 16 bytes, so 148 and 92
// are never data; 64 is also a transport message with at most 32 inner
// bytes, smaller than any real IPv4 TCP or UDP packet but a bare header, and
// counted as the cookie reply.
func notRealData(size int) bool {
	switch size {
	case wgKeepalive, wgInitiation, wgResponse, wgCookieReply:
		return true
	}
	return false
}
