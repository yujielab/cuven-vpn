//go:build !race

package shaping

// raceEnabled reports a build with the race detector, under which the floor's
// property test draws fewer sizes.
const raceEnabled = false
