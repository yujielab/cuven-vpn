//go:build !race

package wg

// perfRace reports a build with the race detector, under which the
// performance harness does not measure.
const perfRace = false
