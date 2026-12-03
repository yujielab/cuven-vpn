//go:build race

package quicpatch

// raceEnabled: the race detector slows a flood too much to fill a window.
const raceEnabled = true
