package fec

import "encoding/binary"

// span is the number of seqs the decoder tracks: twice the window, so a repair covering the newest Window sources
// still fits after a run of losses, and sources that arrive a little out of order at the start still fit.
const span = 2 * MaxWindow

// Decoder recovers lost sources of one direction. Not safe for concurrent use; deliver callbacks must not call back
// into it.
//
// It keeps the sources it has (by seq % span) and up to MaxWindow repairs reduced to the sources still missing, in
// reduced row-echelon form: each kept repair has a pivot column (a missing seq, the oldest it needs) with
// coefficient 1 that no other repair has. A repair whose only nonzero coefficient is its pivot is that source,
// recovered. Data stays until the span forces it out; Expire only stops reporting gaps as missing.
type Decoder struct {
	cfg     Config
	started bool
	base    uint32 // the lowest seq tracked
	top     uint32 // one past the highest seq seen
	present [span]bool
	covered [span]bool // a received repair covers this (missing) seq; a seq the sender skipped never is
	srcN    [span]int  // symbol length of a present source; 0 for one that is not protected
	src     [span][MaxSymbol]byte
	rows    [MaxWindow]row
	pivot   [span]int8 // the row whose pivot is this column, or -1
	recov   [span]bool // a present source that was recovered, not received: checked when it arrives after all
	// credit is the work budget left, in halves (Config.NoBudget): repairs and kept repairs.
	creditRepairs, creditRows int
	earnRepairs, earnRows     int // per new source
	// expired: seqs before expireBefore are given up (not reported missing).
	expired      bool
	expireBefore uint32

	// Recovered counts sources the repairs gave back; Expired gaps given up while a repair covered them; Refused
	// repairs not used (malformed, too old, no room); Inconsistent repairs or recoveries that
	// contradicted what was known, including a recovered source that then arrived different (corruption or a
	// hostile peer; 0 on an honest channel).
	Recovered, Expired, Refused, Inconsistent uint64
	// OverBudget counts repairs refused by the work budget (Config.NoBudget): a few on an honest channel under
	// heavy reordering, not on their own a sign of a hostile peer.
	OverBudget uint64
	// Redundant counts well-formed repairs that covered no missing source (every loss was already repaired, or
	// there was none): dropped unread.
	Redundant uint64
	// work counts the elimination's byte operations (multiply-adds of symbol and coefficient bytes), the cost the
	// budget bounds: a load-independent measure for the tests (TestHostileBudget).
	work uint64
}

type row struct {
	used  bool
	pivot int // column, or -1
	n     int // symbol length
	coef  [span]byte
	sym   [MaxSymbol]byte
}

// NewDecoder returns a decoder for cfg.
func NewDecoder(cfg Config) (*Decoder, error) {
	if err := cfg.valid(); err != nil {
		return nil, err
	}
	// A schedule heavier than the defaults earns twice its own repairs per source (in halves, rounded up; an
	// exact match would leave the credit a random walk that hits zero).
	heavy := 2 * ((2*cfg.Repairs + cfg.Step - 1) / cfg.Step)
	earnRepairs, earnRows := 2*BudgetRepairs, int(2*BudgetRows)
	if float64(cfg.Repairs) > BudgetRepairs*float64(cfg.Step) {
		earnRepairs = max(earnRepairs, heavy)
	}
	if float64(cfg.Repairs) > BudgetRows*float64(cfg.Step) {
		earnRows = max(earnRows, heavy)
	}
	d := &Decoder{cfg: cfg, creditRepairs: 2 * BudgetSlackRepairs, creditRows: 2 * BudgetSlackRows,
		earnRepairs: earnRepairs, earnRows: earnRows}
	for i := range d.pivot {
		d.pivot[i] = -1
	}
	return d, nil
}

func col(seq uint32) int { return int(seq % span) }

// colSeq returns the seq of column c inside the window.
func (d *Decoder) colSeq(c int) uint32 {
	return d.base + uint32((c-col(d.base)+span)%span)
}

// start begins the window so that up to MaxWindow seqs before the first one seen still fit (reordering at the
// start).
func (d *Decoder) start(seq uint32) {
	if !d.started {
		d.started, d.base, d.top = true, seq-MaxWindow, seq
	}
}

// Begin starts the window at seq for a decoder created mid-stream (a relay allocates one only once repairs are on):
// seqs before it were never recorded, so a repair covering any of them is refused instead of taken as covering
// sources that are missing. No effect once the decoder has seen a seq.
func (d *Decoder) Begin(seq uint32) {
	if !d.started {
		d.started, d.base, d.top = true, seq, seq
	}
}

// fit makes seq trackable, sliding the window forward when it is too new. It reports false for a seq below the
// window.
func (d *Decoder) fit(seq uint32) bool {
	d.start(seq)
	if int32(seq-d.base) < 0 {
		return false
	}
	if seq-d.base >= span {
		d.advance(seq - span + 1)
	}
	if int32(seq+1-d.top) > 0 {
		d.top = seq + 1
	}
	return true
}

// advance moves the window's base to to (forward only). A missing seq leaving the window is eliminated from the kept
// repairs (one repair needing it is used up to cancel it from the others), so no equation about the remaining
// sources is lost.
func (d *Decoder) advance(to uint32) {
	if int32(to-d.base) <= 0 {
		return
	}
	if to-d.base >= span {
		for i := range d.rows {
			d.free(i)
		}
		for c := range span {
			d.clearCol(c)
		}
		d.base = to
		if int32(d.top-to) < 0 {
			d.top = to
		}
		return
	}
	rebuild := false
	for s := d.base; s != to; s++ {
		c := col(s)
		if !d.present[c] {
			rebuild = d.eliminate(c) || rebuild
		}
		d.clearCol(c)
	}
	d.base = to
	if int32(d.top-to) < 0 {
		d.top = to
	}
	if rebuild {
		d.rebuild()
	}
}

func (d *Decoder) clearCol(c int) {
	d.present[c], d.covered[c], d.srcN[c], d.recov[c] = false, false, 0, false
}

// eliminate removes column c from every kept repair: one repair needing it cancels it from the others and is
// dropped. It reports whether the rows changed (the reduced form must be rebuilt).
func (d *Decoder) eliminate(c int) bool {
	x := -1
	for i := range d.rows {
		if d.rows[i].used && d.rows[i].coef[c] != 0 {
			x = i
			break
		}
	}
	if x < 0 {
		return false
	}
	xr := &d.rows[x]
	inv := gfInv(xr.coef[c])
	for i := range d.rows {
		if r := &d.rows[i]; i != x && r.used && r.coef[c] != 0 {
			d.addRow(r, xr, gfMulByte(r.coef[c], inv))
		}
	}
	d.free(x)
	return true
}

// rebuild puts the kept repairs back into reduced row-echelon form.
func (d *Decoder) rebuild() {
	for c := range d.pivot {
		d.pivot[c] = -1
	}
	for i := range d.rows {
		d.rows[i].pivot = -1
	}
	for i := range d.rows {
		if d.rows[i].used {
			d.insert(i)
		}
	}
}

func (d *Decoder) free(i int) {
	r := &d.rows[i]
	if !r.used {
		return
	}
	if r.pivot >= 0 && int(d.pivot[r.pivot]) == i {
		d.pivot[r.pivot] = -1
	}
	r.used, r.pivot, r.n = false, -1, 0
	clear(r.coef[:])
}

// Source records a source that arrived (or that the caller delivered itself); pkt is copied. A seq below the window
// is ignored; a newer one slides it. It may make kept repairs solvable, so it takes deliver too (nil discards
// recoveries).
func (d *Decoder) Source(seq uint32, pkt []byte, deliver func(seq uint32, pkt []byte)) {
	if !d.fit(seq) {
		return
	}
	c := col(seq)
	if d.present[c] {
		if d.recov[c] { // recovered, now arrived as well: a free corruption check
			d.recov[c] = false
			if n := d.srcN[c]; n != 2+len(pkt) || string(d.src[c][2:n]) != string(pkt) {
				d.Inconsistent++
			}
		}
		return
	}
	d.present[c] = true
	d.creditRepairs = min(d.creditRepairs+d.earnRepairs, 2*BudgetSlackRepairs)
	d.creditRows = min(d.creditRows+d.earnRows, 2*BudgetSlackRows)
	if len(pkt) > MaxProtected {
		// Never covered by an honest repair; a repair that claimed it cannot be reduced: drop it.
		d.srcN[c] = 0
		for i := range d.rows {
			if d.rows[i].used && d.rows[i].coef[c] != 0 {
				d.Inconsistent++
				d.free(i)
			}
		}
		return
	}
	d.srcN[c] = 2 + len(pkt)
	binary.BigEndian.PutUint16(d.src[c][:], uint16(len(pkt)))
	copy(d.src[c][2:], pkt)
	d.known(c)
	d.solve(deliver)
}

// known subtracts the now-known source in column c from every kept repair.
func (d *Decoder) known(c int) {
	sym := d.src[c][:d.srcN[c]]
	lost := -1
	for i := range d.rows {
		r := &d.rows[i]
		if !r.used || r.coef[c] == 0 {
			continue
		}
		mulAdd(r.sym[:], sym, r.coef[c])
		d.work += uint64(len(sym))
		r.n = max(r.n, len(sym))
		r.coef[c] = 0
		if r.pivot == c { // only one row has a nonzero in a pivot column
			d.pivot[c], r.pivot = -1, -1
			lost = i
		}
	}
	if lost >= 0 {
		d.insert(lost) // it lost its pivot: place it again, now that no row needs column c
	}
}

// Repair takes a repair packet and delivers the sources it (with those kept) recovers; pkt is valid only during
// the call. It returns an error for a malformed repair; a well-formed one it cannot use is counted in Refused.
func (d *Decoder) Repair(b []byte, deliver func(seq uint32, pkt []byte)) error {
	h, sym, err := parseHeader(b)
	if err != nil {
		d.Refused++
		return err
	}
	last := h.first + 31
	for h.mask&(1<<(last-h.first)) == 0 {
		last--
	}
	if last-h.first >= uint32(d.cfg.Window) {
		d.Refused++
		return errRepair
	}
	ri := -1
	for i := range d.rows {
		if !d.rows[i].used {
			ri = i
			break
		}
	}
	// Refusals come before anything moves the window.
	if ri < 0 || d.started && int32(h.first-d.base) < 0 {
		d.Refused++ // no room, or it covers sources the window has forgotten
		return nil
	}
	keep := d.covers(h, last)
	if !d.cfg.NoBudget {
		if d.creditRepairs < 2 || keep && d.creditRows < 2 {
			d.OverBudget++
			d.markCovered(h, last) // Missing still reports what it would have covered: the ARQ's candidates
			return nil
		}
		d.creditRepairs -= 2
		if keep {
			d.creditRows -= 2
		}
	}
	if !keep {
		// Every source it covers is here: it can recover nothing, so its symbol is not even read (checking that it
		// cancels would cost as much as using it; a recovered source that arrives after all is checked instead).
		d.Redundant++
		return nil
	}
	d.start(h.first)
	d.fit(last)
	r := &d.rows[ri]
	r.used, r.pivot, r.n = true, -1, h.symLen
	copy(r.sym[:], sym)
	clear(r.sym[h.symLen:])
	for i := uint32(0); i <= last-h.first; i++ {
		seq := h.first + i
		c := col(seq)
		if h.mask&(1<<i) == 0 {
			continue // not covered: the sender skipped it, or it is not protected
		}
		k := coef(h.first, h.id, seq)
		if d.present[c] {
			if d.srcN[c] == 0 { // a source that cannot be covered
				d.Inconsistent++
				d.free(ri)
				return nil
			}
			mulAdd(r.sym[:], d.src[c][:d.srcN[c]], k)
			d.work += uint64(d.srcN[c])
			r.n = max(r.n, d.srcN[c])
		} else {
			r.coef[c] = k
			d.covered[c] = true
		}
	}
	d.insert(ri) // it covers a missing source (keep): the window moved only forward, past none of its seqs
	d.solve(deliver)
	return nil
}

// markCovered marks the missing seqs a refused repair covers inside the window, so Missing reports them.
func (d *Decoder) markCovered(h repairHeader, last uint32) {
	if !d.started {
		return
	}
	for i := uint32(0); i <= last-h.first; i++ {
		seq := h.first + i
		if h.mask&(1<<i) != 0 && int32(seq-d.base) >= 0 && int32(seq-d.top) < 0 && !d.present[col(seq)] {
			d.covered[col(seq)] = true
		}
	}
}

// covers reports, without any work on symbols, whether the repair covers a source the decoder does not have (so it
// would be kept).
func (d *Decoder) covers(h repairHeader, last uint32) bool {
	for i := uint32(0); i <= last-h.first; i++ {
		seq := h.first + i
		if h.mask&(1<<i) == 0 {
			continue
		}
		if !d.started || seq-d.base >= span || !d.present[col(seq)] {
			return true
		}
	}
	return false
}

// insert reduces row i against the pivots and, if anything is left, makes it a pivot row on its oldest remaining
// column (eliminating that column from the other rows).
func (d *Decoder) insert(i int) {
	r := &d.rows[i]
	for c := range span {
		if k := r.coef[c]; k != 0 {
			if p := d.pivot[c]; p >= 0 && int(p) != i {
				d.addRow(r, &d.rows[p], k)
			}
		}
	}
	p := -1
	for k := range span {
		if c := (col(d.base) + k) % span; r.coef[c] != 0 {
			p = c
			break
		}
	}
	if p < 0 {
		// Redundant: its symbol must have cancelled too.
		for _, v := range r.sym[:r.n] {
			if v != 0 {
				d.Inconsistent++
				break
			}
		}
		d.free(i)
		return
	}
	inv := gfInv(r.coef[p])
	mulInPlace(r.coef[:], inv)
	mulInPlace(r.sym[:r.n], inv)
	r.pivot = p
	d.pivot[p] = int8(i)
	for j := range d.rows {
		if o := &d.rows[j]; j != i && o.used && o.coef[p] != 0 {
			d.addRow(o, r, o.coef[p])
		}
	}
}

// addRow sets dst -= k·src (in GF(2^8), subtraction is addition).
func (d *Decoder) addRow(dst, src *row, k byte) {
	t := &gfMul[k]
	for c, v := range src.coef {
		if v != 0 {
			dst.coef[c] ^= t[v]
		}
	}
	mulAdd(dst.sym[:], src.sym[:src.n], k)
	d.work += uint64(span + src.n)
	dst.n = max(dst.n, src.n)
}

// solve delivers every row reduced to its pivot alone.
func (d *Decoder) solve(deliver func(seq uint32, pkt []byte)) {
	for changed := true; changed; {
		changed = false
		for i := range d.rows {
			r := &d.rows[i]
			if !r.used || r.pivot < 0 || !alone(r) {
				continue
			}
			c := r.pivot
			n := int(binary.BigEndian.Uint16(r.sym[:]))
			if n+2 > r.n || n > MaxProtected || d.present[c] {
				d.Inconsistent++
				d.free(i)
				continue
			}
			seq := d.colSeq(c)
			d.free(i)
			d.present[c], d.srcN[c], d.recov[c] = true, n+2, true
			copy(d.src[c][:], r.sym[:n+2])
			d.Recovered++
			if deliver != nil {
				deliver(seq, d.src[c][2:n+2])
			}
			changed = true
		}
	}
}

func alone(r *row) bool {
	for c, v := range r.coef {
		if v != 0 && c != r.pivot {
			return false
		}
	}
	return true
}

// givenUp reports whether seq is before the caller's deadline mark.
func (d *Decoder) givenUp(seq uint32) bool { return d.expired && int32(seq-d.expireBefore) < 0 }

// Present reports whether seq is in the window and its source is known (arrived or recovered).
func (d *Decoder) Present(seq uint32) bool {
	return d.started && int32(seq-d.base) >= 0 && seq-d.base < span && d.present[col(seq)]
}

// Missing calls fn for every seq inside the window, up to the highest seen, that a received repair covers and that
// has neither arrived nor been recovered nor been given up: the candidates for the caller's bounded retransmission.
// Seqs the sender skipped or never protected are not reported.
func (d *Decoder) Missing(fn func(seq uint32)) {
	if !d.started {
		return
	}
	for s := d.base; s != d.top; s++ {
		c := col(s)
		if !d.present[c] && d.covered[c] && !d.givenUp(s) {
			fn(s)
		}
	}
}

// Expire gives up on every seq before before (the caller's deadline passed): Missing no longer reports them. The
// window keeps the sources it has, so repairs still covering them stay useful for newer losses.
func (d *Decoder) Expire(before uint32) {
	if !d.started {
		return
	}
	if d.expired && int32(before-d.expireBefore) <= 0 {
		return
	}
	from := d.base
	if d.expired && int32(d.expireBefore-d.base) > 0 {
		from = d.expireBefore
	}
	for s := from; int32(s-before) < 0 && int32(s-d.top) < 0; s++ {
		if c := col(s); !d.present[c] && d.covered[c] {
			d.Expired++
		}
	}
	d.expired, d.expireBefore = true, before
}
