//go:build !sim

package wg

// censusSend is the idle-send census's tag (census_sim.go, internal/sim's TestIdleSendCensus); nothing in the
// product build.
func censusSend(string) {}
