// Package meter is DESIGN12-U10, the on-device length-privacy meter: for one
// direction of one tunnel it counts how envelope true lengths (in 12 classes)
// co-occur with the wire sizes the size channel chose and with the default
// padding draws, and computes the remaining uncertainty of the length class
// from those counts, for 诊断's 「本次连接：长度不确定性 x 比特（默认填充 y）」.
//
// The meter reads true lengths, so the size channel (core/shaping/channel)
// must never import it; the seal path writes into it. It is memory only
// (about 2.5 KB), never persisted or sent, and cleared with the tunnel. It is
// a counted statistic of this session's own traffic, not a classifier and
// not a measure of resistance to real traffic analysis.
package meter

import (
	"math"
	"sync"
)

// Classes is the number of true-length classes.
const Classes = 12

// classEdges are the exclusive upper bounds of the first 11 true-length
// classes (unpadded envelope bytes); the twelfth holds everything longer.
// They are not the bucket edges, so the statistic sees how much of the
// length inside a bucket stays hidden.
var classEdges = [Classes - 1]int{80, 112, 144, 192, 256, 384, 576, 800, 1024, 1200, 1360}

// Wire classes: every multiple of 16 from 96 to 1440 (85), the grid limits
// that are not multiples of 16 and the codec ceiling (5), and one class for
// everything else (the identity draws above the last bucket of a limit below
// 1452, where wire size and default draw are equal).
const (
	wireStep    = 16
	wireFirst   = 96
	wireLast    = 1440
	wireGrid    = (wireLast-wireFirst)/wireStep + 1
	wireClasses = wireGrid + len(oddLimits) + 1
)

var oddLimits = [...]int{1300, 1350, 1400, 1420, 1452}

// drawClasses: the 11 bucket values and the same "everything else" class.
var buckets = [...]int{96, 128, 192, 256, 384, 512, 768, 1024, 1232, 1360, 1452}

const drawClasses = len(buckets) + 1

// MinShown is the number of envelopes below which the estimate is too
// biased to show (about 0.03 bit at this size).
const MinShown = 10_000

// Meter counts one direction. The zero value is ready; it is safe for
// concurrent use.
type Meter struct {
	mu       sync.Mutex
	wire     [Classes][wireClasses]uint16
	draw     [Classes][drawClasses]uint16
	n        uint64 // envelopes recorded
	unpadded uint64 // unpadded bytes
	pad      uint64 // padding bytes above the true length (wire - true)
	padD     uint64 // what default padding would have added (draw - true)
}

func lengthClass(t int) int {
	for i, e := range classEdges {
		if t < e {
			return i
		}
	}
	return Classes - 1
}

func wireClass(w int) int {
	if w%wireStep == 0 && w >= wireFirst && w <= wireLast {
		return (w - wireFirst) / wireStep
	}
	for i, l := range oddLimits {
		if w == l {
			return wireGrid + i
		}
	}
	return wireClasses - 1
}

func drawClass(d int) int {
	for i, b := range buckets {
		if d == b {
			return i
		}
	}
	return drawClasses - 1
}

// Record counts one envelope: its true (unpadded) length, the default draw
// and the wire size sent.
func (m *Meter) Record(trueLen, draw, wire int) {
	if trueLen < 1 || draw < trueLen || wire < draw {
		return
	}
	c, wc, dc := lengthClass(trueLen), wireClass(wire), drawClass(draw)
	m.mu.Lock()
	if m.wire[c][wc] == math.MaxUint16 || m.draw[c][dc] == math.MaxUint16 {
		m.halve()
	}
	m.wire[c][wc]++
	m.draw[c][dc]++
	m.n++
	m.unpadded += uint64(trueLen)
	m.pad += uint64(wire - trueLen)
	m.padD += uint64(draw - trueLen)
	m.mu.Unlock()
}

// halve divides every count by two, keeping proportions, when one would
// overflow. The estimate then reflects mostly recent envelopes.
func (m *Meter) halve() {
	for i := range m.wire {
		for j := range m.wire[i] {
			m.wire[i][j] >>= 1
		}
		for j := range m.draw[i] {
			m.draw[i][j] >>= 1
		}
	}
}

// Reset clears every count, as at tunnel close.
func (m *Meter) Reset() {
	m.mu.Lock()
	m.wire, m.draw = [Classes][wireClasses]uint16{}, [Classes][drawClasses]uint16{}
	m.n, m.unpadded, m.pad, m.padD = 0, 0, 0, 0
	m.mu.Unlock()
}

// Estimate is the meter's reading. Uncertainties are in bits of the
// 12-class true length; each is an interval from the plug-in estimate (biased
// low) to its Miller-Madow correction.
type Estimate struct {
	N uint64
	// Wire is H(class | wire size), Default H(class | default draw).
	WireLow, WireHigh       float64
	DefaultLow, DefaultHigh float64
	// Padding and DefaultPadding are padding bytes over unpadded bytes, for
	// what was sent and for what default padding would have sent.
	Padding, DefaultPadding float64
	// Shown is false below MinShown envelopes.
	Shown bool
}

// Estimate computes the reading from the counts.
func (m *Meter) Estimate() Estimate {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := Estimate{N: m.n, Shown: m.n >= MinShown}
	if m.unpadded > 0 {
		e.Padding = float64(m.pad) / float64(m.unpadded)
		e.DefaultPadding = float64(m.padD) / float64(m.unpadded)
	}
	e.WireLow, e.WireHigh = conditional(m.wire[:])
	e.DefaultLow, e.DefaultHigh = conditionalD(m.draw[:])
	return e
}

func conditional(rows [][wireClasses]uint16) (low, high float64) {
	var cols [wireClasses]float64
	var cells []float64
	for _, r := range rows {
		for j, v := range r {
			if v > 0 {
				cols[j] += float64(v)
				cells = append(cells, float64(v))
			}
		}
	}
	return finish(cells, cols[:])
}

func conditionalD(rows [][drawClasses]uint16) (low, high float64) {
	var cols [drawClasses]float64
	var cells []float64
	for _, r := range rows {
		for j, v := range r {
			if v > 0 {
				cols[j] += float64(v)
				cells = append(cells, float64(v))
			}
		}
	}
	return finish(cells, cols[:])
}

// finish returns H(T|X) = H(T,X) - H(X) by plug-in, and with the
// Miller-Madow correction (K-1)/(2N ln 2) applied to each entropy.
func finish(cells, cols []float64) (low, high float64) {
	var n float64
	for _, c := range cols {
		n += c
	}
	if n == 0 {
		return 0, 0
	}
	h := func(v []float64) (float64, int) {
		var s float64
		k := 0
		for _, x := range v {
			if x > 0 {
				p := x / n
				s -= p * math.Log2(p)
				k++
			}
		}
		return s, k
	}
	hj, kj := h(cells)
	hx, kx := h(cols)
	low = max(hj-hx, 0)
	high = max(low+float64(kj-kx)/(2*n*math.Ln2), low)
	return low, high
}
