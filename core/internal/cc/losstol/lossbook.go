package losstol

// lossBook keeps what the floor needs to learn only the path's random loss (R21 latency-3), for BBR1 and the
// own-core Controller alike:
//
//   - A spurious loss is refunded. The controllers hear of a loss when it is declared and, if the packet was only
//     late, of that again (OnSpuriousLoss, by packet number). The book remembers the last lost packets' bytes and
//     the round that counted them. A refund in the same round takes the bytes back out of the round's count; a
//     refund after the round was learned redoes that round's learning step from the floor it started at (prev), so
//     a refunded loss leaves the floor exactly as if it had never been reported. A round is learned when it ends,
//     as before: learning it a round late instead cost Rome's simulated goodput at 10 % loss (the floor is
//     re-learned after every probe reset).
//   - An outage is not learned. A round whose loss is over twice what the sender may ever pay back (MaxLoss) is not
//     random loss, and neither is what is declared lost around two or more probe timeouts in a row: a path that
//     went away for seconds shows no queue, so the queue test alone took its dropped window for random loss. The
//     rounds are cut by time or by bytes delivered, not by the outage, so the round before and the round after
//     hold part of its loss diluted under the bound: the round before is unlearned (undo), the round after skipped.
//
// Config.NoLossBook turns both rules off (off): nothing is recorded, so nothing is refunded, a probe timeout is
// not noted, and a round is learned whenever the caller's own tests allow it, as before R21.
type lossBook struct {
	off  bool
	log  [lossLog]lostEntry
	next int
	// prev is the last finished round: its count, and if it was learned the floor before and after that step and
	// the step's weight. valid: nothing else has changed the floor since (a hold's clamp, a probe's reset).
	prev struct {
		learned, valid       bool
		acked, lost          int
		before, after, alpha float64
		fast                 bool // the step counted toward FastFloor's first rounds
	}
	// ptoRun counts probe timeouts since the last acknowledgement; outage is how many more rounds end unlearned.
	ptoRun, outage int
}

// lossLog is how many lost packets the book remembers for a refund: more than two rounds' losses at any loss the
// floor learns on the paths these controllers serve; an older or unrecorded packet's refund is ignored (the loss
// stands, as before).
const lossLog = 256

type lostEntry struct {
	pn    int64
	bytes int32
	round int32
	probe bool
	used  bool
}

// lost records a packet counted as lost in round.
func (k *lossBook) lost(pn int64, bytes, round int, probe bool) {
	if k.off {
		return
	}
	k.log[k.next] = lostEntry{pn: pn, bytes: int32(bytes), round: int32(round), probe: probe, used: true}
	k.next = (k.next + 1) % lossLog
}

// refund returns and forgets the record of pn.
func (k *lossBook) refund(pn int64) (lostEntry, bool) {
	for i := range k.log {
		if e := &k.log[i]; e.used && e.pn == pn {
			out := *e
			e.used = false
			return out, true
		}
	}
	return lostEntry{}, false
}

// acked notes that the peer answered: a run of probe timeouts is over.
func (k *lossBook) acked() { k.ptoRun = 0 }

// pto notes a probe timeout; the second in a row marks this round and the next as an outage's.
func (k *lossBook) pto() {
	if k.off {
		return
	}
	if k.ptoRun++; k.ptoRun >= 2 {
		k.outage = 2
	}
}

// judge is called first when a round ends, with its counts and whether the caller's own tests let it be learned.
// It reports whether to learn the round, and whether to take the previous round's learning back first (undo: the
// caller sets its floor to prev.before).
func (k *lossBook) judge(acked, lost int, eligible bool, maxLoss float64) (loss float64, learn, undo bool) {
	if k.off {
		if eligible && acked+lost > 0 {
			return float64(max(lost, 0)) / float64(acked+lost), true, false
		}
		return 0, false, false
	}
	if acked+lost > 0 && float64(max(lost, 0)) > 2*maxLoss*float64(acked+lost) {
		k.outage = max(k.outage, 2) // this round and the next
	}
	if k.outage > 0 {
		undo = k.prev.learned && k.prev.valid
		k.outage--
		return 0, false, undo
	}
	if eligible && acked+lost > 0 {
		return float64(max(lost, 0)) / float64(acked+lost), true, false
	}
	return 0, false, false
}

// close records the round that just ended as prev: learned says whether its loss moved the floor from before to
// after with weight alpha.
func (k *lossBook) close(acked, lost int, learned bool, before, after, alpha float64, fast bool) {
	k.prev.learned, k.prev.valid = learned, learned
	k.prev.acked, k.prev.lost = acked, lost
	k.prev.before, k.prev.after, k.prev.alpha, k.prev.fast = before, after, alpha, fast
}

// touched notes the floor as it stands when the caller's round end is done: if something after the learning step
// changed it, a later refund must not write over that.
func (k *lossBook) touched(floor float64) {
	if floor != k.prev.after {
		k.prev.valid = false
	}
}

// refundPrev takes bytes of loss back out of the previous round and, if that round's learning still stands, returns
// the floor it would have left without them.
func (k *lossBook) refundPrev(bytes int, maxLoss float64) (floor float64, ok bool) {
	k.prev.lost -= bytes
	k.prev.acked += bytes
	if !k.prev.learned || !k.prev.valid || k.prev.acked+k.prev.lost <= 0 {
		return 0, false
	}
	loss := float64(max(k.prev.lost, 0)) / float64(k.prev.acked+k.prev.lost)
	k.prev.after = k.prev.before + k.prev.alpha*(min(loss, maxLoss)-k.prev.before)
	return k.prev.after, true
}
