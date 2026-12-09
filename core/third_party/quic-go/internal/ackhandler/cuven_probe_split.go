package ackhandler

// Cuven: patch 46, split probe pairs (Config.ProbeSplit).
//
// Patch 37's ceiling probes a silent path every ceiling: during a blackhole of a few seconds about five times the
// probes of upstream's doubling, a count a censor can read without a key (Solomon security review M3). Split pairs
// keep upstream's budget and move only its second packets. Upstream sends two probe packets at every PTO, at
// b, 3b, 7b, 15b, ... after the last send (b the path's unscaled PTO). Split sends one packet per PTO at b, 2b, 3b,
// 5b, 7b, 11b, 15b, ...: the intervals b, b, b, 2b, 2b, 4b, 4b, ..., so the exponent after the n-th PTO of a run is
// (n−1)/2. Its k-th packet never leaves before upstream's k-th, so over any window that starts with the run it has
// sent at most as many packets as upstream, and it probes the gaps of upstream's series, which roughly halves the
// wait for the next probe once the path is back. Patch 37's second half (a packet heard while PTOs run sends one
// probe at once) comes with it. The Initial and Handshake spaces keep upstream's backoff. With a ceiling set the
// ceiling wins.

// SetProbeSplit turns split pairs on.
func (h *sentPacketHandler) SetProbeSplit(on bool) { h.cuvenProbe.split = on }

// cuvenSplitExp is the backoff exponent split pairs use after ptoCount PTOs of a run.
func cuvenSplitExp(ptoCount uint32) uint32 {
	if ptoCount == 0 {
		return 0
	}
	return (ptoCount - 1) / 2
}
