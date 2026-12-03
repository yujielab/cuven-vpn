package dga

import (
	"encoding/binary"
	"slices"
	"testing"
)

// TestLoadBounds: coefficients, intercept and threshold out of range are
// refused; the embedded model is within them.
func TestLoadBounds(t *testing.T) {
	if _, err := Load(embedded); err != nil {
		t.Fatalf("embedded model refused: %v", err)
	}
	off := len(magic) + V*V + V*V*V
	for name, at := range map[string]struct {
		offset int
		value  int64
	}{
		"coefficient": {off, MaxCoefficient + 1},
		"intercept":   {off + FeatureCount*8, -MaxCoefficient - 1},
		"threshold":   {off + (FeatureCount+1)*8, MaxThreshold + 1},
	} {
		b := slices.Clone(embedded)
		binary.LittleEndian.PutUint64(b[at.offset:], uint64(at.value))
		if _, err := Load(b); err == nil {
			t.Errorf("%s %d accepted", name, at.value)
		}
	}
}
