package chrometls

// StageBCache is a stage B (cuventls) session cache, from NewStageBCache. It
// is opaque so that builds without the cuvenstageb tag, every shipping build
// until the W6 gate, do not link cuventls: there NewStageBCache returns nil
// and allocates nothing.
type StageBCache interface{ isStageBCache() }
