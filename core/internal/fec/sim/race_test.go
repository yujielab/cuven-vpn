//go:build race

package sim

// raceEnabled: the race detector is on (the tests shorten their spans and seeds; CI runs them in full without it).
const raceEnabled = true
