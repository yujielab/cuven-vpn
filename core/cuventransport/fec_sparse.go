package cuventransport

import (
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fec"
)

// Sparse real-time repair (Cuven Rome's udpfec, R21; SetSparseRepair). A slow flow (a call, a game: a few hundred
// packets a second) gets little from the level's schedule: at 16 sources to 2 repairs and 250 packets a second a
// burst is due every 64 ms, and the time bound's forced burst needs credit (one repair per four sources there)
// and waits for the 10 ms tick, so a lost packet is rebuilt 10 to 20 ms after it should have arrived. That is
// where a real-time flow's jitter comes from on a lossy path. In sparse mode every source of a slow flow is
// followed at once by one repair over the window: when that source alone is missing, the repair rebuilds it as
// soon as it arrives, one packet behind.
//
// The mode is for slow flows only and only while the level's schedule is on (a lossy path): a flow is slow while
// it sent at most sparseMaxSources in each of the last two sparseWindow periods. Two budgets bound what it adds,
// both charged with the bytes of the repair actually sent (a repair is as long as the longest of the window's
// sources, whatever the size of the source it follows):
//   - sparseRate bytes of repair a second, whatever the flow;
//   - sparseRatio times the flow's own bytes: a flow of small packets with an occasional large one would
//     otherwise send a large repair behind every small packet.
//
// A flow that is faster, or would cost more than either, keeps the level's schedule.
//
// The repair must not overtake its source: a repair that arrives first finds the source missing, is kept, and
// spends the decoder's budget for kept repairs (fec.BudgetRows), which a run of them exhausts. Both leave in one
// call on one path, in order; a path that reorders neighbours often would lose some of the gain.
//
// Solomon's sessions never set it: their envelopes are as before (TestFECSparseOffSameEnvelopes).
const (
	sparseWindow     = 50 * time.Millisecond
	sparseMaxSources = 30        // per window: 600 packets a second
	sparseRate       = 4e6 / 8   // bytes of repair a second: 4 Mbit/s
	sparseBurst      = 16 * 1500 // the rate's bucket: a window's worth of full packets
	sparseRatio      = 1.25      // repair bytes per source byte, at most
	sparseRatioBurst = 2 * 1500  // the ratio's bucket
)

// fecSparse is the sparse mode's state, under the session's lock.
type fecSparse struct {
	on        bool
	winStart  time.Duration
	started   bool
	cur, prev int     // sources in the current window and the one before (0: none, or not measured)
	tokens    float64 // the rate's budget, bytes
	tokensAt  time.Duration
	earned    float64 // the ratio's budget: what the flow's own bytes have earned, bytes
	lastSize  int     // the last repair's size: what the next is expected to cost
	active    bool    // the last source was followed by its repair (tests, counters)
}

// SetSparseRepair turns sparse real-time repair on or off for this session. Cuven Rome's udpfec sets it
// (NewRomeFECSession); Solomon's sessions do not. Call it before the first send.
func (s *FECSession) SetSparseRepair(on bool) {
	s.mu.Lock()
	s.sparse.on = on
	s.sparse.tokens, s.sparse.earned = sparseBurst, sparseRatioBurst
	s.mu.Unlock()
}

// slow counts the source sent now and reports whether the flow is slow: it has been sending for a whole window,
// at no more than sparseMaxSources in the last whole window and in this one so far. Windows are counted from the
// flow's first source, and again from the first source after a silent window, so a fast flow's first window is a
// whole one and it never counts as slow.
func (sp *fecSparse) slow(now time.Duration) bool {
	switch gap := now - sp.winStart; {
	case !sp.started || gap >= 2*sparseWindow:
		sp.started, sp.winStart, sp.prev, sp.cur = true, now, 0, 0
	case gap >= sparseWindow:
		sp.winStart, sp.prev, sp.cur = sp.winStart+sparseWindow, sp.cur, 0
	}
	sp.cur++
	return sp.prev >= 1 && sp.prev <= sparseMaxSources && sp.cur <= sparseMaxSources
}

// sparseRepairLocked follows the source just added with one repair when the session is in sparse mode. It is
// called after the level's own repairs for that source were sent.
func (s *FECSession) sparseRepairLocked(now time.Duration, size int) {
	sp := &s.sparse
	if !sp.on {
		return
	}
	sp.active = false
	slow := sp.slow(now)
	sp.tokens = min(sparseBurst, sp.tokens+sparseRate*(now-sp.tokensAt).Seconds())
	sp.tokensAt = now
	sp.earned = min(sparseRatioBurst, sp.earned+sparseRatio*float64(size+SeqDataHeader))
	if !slow || s.enc == nil || s.enc.Off() || s.enc.Pending() == 0 {
		return // a fast flow, a clean path, or the level's burst just covered this source
	}
	// The repair's size is the encoder's to decide (the longest source in its window): expect the last one's, or
	// this source's before any, and charge what was sent.
	expect := float64(max(sp.lastSize, size+SeqDataHeader))
	if sp.tokens < expect || sp.earned < expect {
		return // over a budget: the level's schedule carries on
	}
	if n := s.enc.ForceBurst(1); n > 0 {
		// What this call sent, not a difference of the counters: a relay's Rome sessions share one set of
		// counters, and another session's repairs in between were charged here; the expected size then grew past
		// what the ratio's budget can ever hold, and the session sent no sparse repair again.
		if sent := s.repairsLocked(n); sent > 0 {
			sp.lastSize = min(sent, fec.MaxRepair) // one repair's size at most, whatever was owed besides
			sp.tokens -= float64(sent)
			sp.earned -= float64(sent)
			sp.active = true
		}
	}
}
