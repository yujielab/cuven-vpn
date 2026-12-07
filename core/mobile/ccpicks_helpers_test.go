package mobile

import "testing"

// setCCPicks sets 自动's clean and lossy-long picks for one test and restores them after it (both are atomics: 自动's
// feed goroutine reads them, see ccauto.go).
func setCCPicks(t *testing.T, clean, lossy int64) {
	t.Helper()
	restoreCCPicks(t)
	ccCleanV.Store(clean)
	ccLossyLongV.Store(lossy)
}

// restoreCCPicks restores the clean and lossy-long picks after the test, whatever it sets them to meanwhile.
func restoreCCPicks(t *testing.T) {
	t.Helper()
	clean, lossy := ccClean(), ccLossyLong()
	t.Cleanup(func() { ccCleanV.Store(clean); ccLossyLongV.Store(lossy) })
}

// setCCUnseen sets ccUnseenLossTolerant for one test and restores it after.
func setCCUnseen(t *testing.T, on bool) {
	t.Helper()
	saved := ccUnseenLossTolerant()
	ccUnseenLossTolerantV.Store(on)
	t.Cleanup(func() { ccUnseenLossTolerantV.Store(saved) })
}
