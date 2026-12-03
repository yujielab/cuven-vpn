package train

import "github.com/yujielab/cuven-vpn/core/cuventransport"

// Window features describe the sizes an on-path observer sees in a run of
// consecutive datagrams, separately for each direction. They deliberately
// exclude timing and the up/down ratio, which a size policy cannot change:
//
//   - a histogram of sizes in 32-byte classes (46 classes),
//   - a histogram of size mod 16,
//   - a 4x4 matrix of transitions between coarse size classes for
//     consecutive datagrams of the same direction,
//   - the fraction of such pairs with equal sizes, and with sizes at most
//     16 bytes apart.
//
// Histograms are normalised by the direction's datagram count and pair
// features by its pair count, so the logit of a linear discriminator is a sum
// of per-datagram terms, which the trainer uses for credit assignment.
const (
	histogramClasses = 46
	histogramWidth   = 32
	moduloClasses    = 16
	coarseClasses    = 4
	transitionBase   = histogramClasses + moduloClasses
	repeatFeature    = transitionBase + coarseClasses*coarseClasses
	nearFeature      = repeatFeature + 1
	perDirection     = nearFeature + 1
	// featureCount is the length of a window feature vector.
	featureCount = 2 * perDirection
)

func histogramIndex(dir cuventransport.Direction, size int) int {
	return int(dir)*perDirection + min(max(size, 0)/histogramWidth, histogramClasses-1)
}

func moduloIndex(dir cuventransport.Direction, size int) int {
	return int(dir)*perDirection + histogramClasses + max(size, 0)%moduloClasses
}

func coarseClass(size int) int {
	switch {
	case size <= 160:
		return 0
	case size <= 600:
		return 1
	case size <= 1200:
		return 2
	}
	return 3
}

func transitionIndex(dir cuventransport.Direction, previous, size int) int {
	return int(dir)*perDirection + transitionBase + coarseClass(previous)*coarseClasses + coarseClass(size)
}

// windowLayout holds the size-independent structure of a window: per
// direction counts and, for each datagram, the index of the previous datagram
// of the same direction (-1 if none).
type windowLayout struct {
	count    [2]int
	pairs    [2]int
	previous []int
}

func (l *windowLayout) build(dirs []cuventransport.Direction) {
	l.count, l.pairs = [2]int{}, [2]int{}
	l.previous = l.previous[:0]
	last := [2]int{-1, -1}
	for i, dir := range dirs {
		l.count[dir]++
		l.previous = append(l.previous, last[dir])
		if last[dir] >= 0 {
			l.pairs[dir]++
		}
		last[dir] = i
	}
}

// windowFeatures writes the features of one window into dst.
func windowFeatures(dst []float64, layout *windowLayout, dirs []cuventransport.Direction, sizes []int) {
	clear(dst)
	layout.build(dirs)
	for i, dir := range dirs {
		size := sizes[i]
		inverse := 1 / float64(layout.count[dir])
		dst[histogramIndex(dir, size)] += inverse
		dst[moduloIndex(dir, size)] += inverse
		j := layout.previous[i]
		if j < 0 {
			continue
		}
		pair := 1 / float64(layout.pairs[dir])
		dst[transitionIndex(dir, sizes[j], size)] += pair
		base := int(dir) * perDirection
		if delta := size - sizes[j]; delta == 0 {
			dst[base+repeatFeature] += pair
		} else if delta >= -16 && delta <= 16 {
			dst[base+nearFeature] += pair
		}
	}
}

// pairTerm returns the linear discriminator's logit contribution of the pair
// (previous, size) in direction dir.
func pairTerm(weights []float64, layout *windowLayout, dir cuventransport.Direction, previous, size int) float64 {
	base := int(dir) * perDirection
	term := weights[transitionIndex(dir, previous, size)]
	if delta := size - previous; delta == 0 {
		term += weights[base+repeatFeature]
	} else if delta >= -16 && delta <= 16 {
		term += weights[base+nearFeature]
	}
	return term / float64(layout.pairs[dir])
}

// ownTerm returns the linear discriminator's logit contribution of one
// datagram's own histogram entries.
func ownTerm(weights []float64, layout *windowLayout, dir cuventransport.Direction, size int) float64 {
	return (weights[histogramIndex(dir, size)] + weights[moduloIndex(dir, size)]) / float64(layout.count[dir])
}
