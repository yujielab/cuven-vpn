package fec

import "encoding/binary"

// span is the number of seqs the decoder tracks: twice the window, so a repair covering the newest Window sources
// still fits after a run of losses.
const span = 2 * MaxWindow

// Decoder recovers lost sources of one direction. Not safe for concurrent use.
//
// It keeps the sources it has (by seq % span) and up to MaxWindow repairs reduced to the sources still missing, in
// reduced row-echelon form: each kept repair has a pivot column (a missing seq) with coefficient 1 that no other
// repair has. A repair whose only nonzero coefficient is its pivot is that source, recovered.
type Decoder struct {
	cfg     Config
	started bool
	base    uint32 // the lowest seq tracked
	top     uint32 // one past the highest seq seen
	present [span]bool
	srcN    [span]int // symbol length of a present source; 0 for one that is not protected
	src     [span][MaxSymbol]byte
	rows    [MaxWindow]row
	pivot   [span]int8 // the row whose pivot is this column, or -1

	// Recovered counts sources the repairs gave back; Refused counts repairs not used (malformed, too old, no room);
	// Inconsistent counts repairs or recoveries that contradicted what was known (corruption or a hostile peer).
	Recovered, Refused, Inconsistent uint64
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
	d := &Decoder{cfg: cfg}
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

// fit makes seq trackable, sliding the window forward when it is too new. It reports false for a seq below the
// window.
func (d *Decoder) fit(seq uint32) bool {
	if !d.started {
		d.started, d.base, d.top = true, seq, seq
	}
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

// advance moves the window's base to to (forward only): sources leaving it are forgotten, and repairs that still
// need one of them are dropped.
func (d *Decoder) advance(to uint32) {
	if int32(to-d.base) <= 0 {
		return
	}
	if to-d.base >= span {
		for i := range d.rows {
			d.free(i)
		}
		for c := range span {
			d.present[c], d.srcN[c] = false, 0
		}
		d.base = to
		if int32(d.top-to) < 0 {
			d.top = to
		}
		return
	}
	for s := d.base; s != to; s++ {
		c := col(s)
		if !d.present[c] {
			for i := range d.rows {
				if r := &d.rows[i]; r.used && r.coef[c] != 0 {
					d.free(i)
				}
			}
		}
		d.present[c], d.srcN[c] = false, 0
	}
	d.base = to
	if int32(d.top-to) < 0 {
		d.top = to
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

// Source records a source that arrived (or that the caller delivered itself); pkt is copied. It may make kept
// repairs solvable, so it takes deliver too (nil discards recoveries).
func (d *Decoder) Source(seq uint32, pkt []byte, deliver func(seq uint32, pkt []byte)) {
	if !d.fit(seq) {
		return
	}
	c := col(seq)
	if d.present[c] {
		return
	}
	d.present[c] = true
	if len(pkt) > MaxProtected {
		d.srcN[c] = 0 // never covered by a repair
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
// the call. It returns an error for a malformed repair.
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
	if !d.fit(h.first) || !d.fit(last) || int32(h.first-d.base) < 0 {
		d.Refused++ // covers sources the window has forgotten
		return nil
	}
	ri := -1
	for i := range d.rows {
		if !d.rows[i].used {
			ri = i
			break
		}
	}
	if ri < 0 {
		d.Refused++
		return nil
	}
	r := &d.rows[ri]
	r.used, r.pivot, r.n = true, -1, h.symLen
	copy(r.sym[:], sym)
	clear(r.sym[h.symLen:])
	unknown := false
	for i := range MaxWindow {
		if h.mask&(1<<i) == 0 {
			continue
		}
		seq := h.first + uint32(i)
		c, k := col(seq), coef(h.first, h.id, seq)
		if d.present[c] {
			mulAdd(r.sym[:], d.src[c][:d.srcN[c]], k)
			r.n = max(r.n, d.srcN[c])
		} else {
			r.coef[c] = k
			unknown = true
		}
	}
	if !unknown {
		d.free(ri) // every source it covers is here
		return nil
	}
	d.insert(ri)
	d.solve(deliver)
	return nil
}

// insert reduces row i against the pivots and, if anything is left, makes it a pivot row (eliminating its pivot
// column from the other rows).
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
	for c := range span {
		if r.coef[c] != 0 {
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
			d.present[c], d.srcN[c] = true, n+2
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

// Missing calls fn for every seq inside the window, up to the highest seen, that has neither arrived nor been
// recovered: the candidates for the caller's bounded retransmission.
func (d *Decoder) Missing(fn func(seq uint32)) {
	if !d.started {
		return
	}
	for s := d.base; s != d.top; s++ {
		if !d.present[col(s)] {
			fn(s)
		}
	}
}

// Expire gives up on every seq before before (the caller's deadline passed): the window slides past them.
func (d *Decoder) Expire(before uint32) {
	if d.started {
		d.advance(before)
	}
}
