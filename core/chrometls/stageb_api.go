package chrometls

// StageBCache is a stage B (cuventls) session cache, from NewStageBCache. It
// is opaque so that builds without the cuvenstageb tag, every shipping build
// until the W6 gate, do not link cuventls: there NewStageBCache returns nil
// and allocates nothing.
type StageBCache interface{ isStageBCache() }

// ScopeStageBCache returns c with every key filed under scope, so sessions from one scope are never offered in
// another (wg's per-address resumption state). A nil c, or any c in a build without stage B, gives nil.
func ScopeStageBCache(c StageBCache, scope string) StageBCache {
	if c == nil {
		return nil
	}
	return scopeStageBCache(c, scope)
}
