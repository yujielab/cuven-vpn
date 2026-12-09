package cuventransport

import (
	"math"
	"testing"
)

// Review item 9: the default resume budget of all sessions follows the host, as the carrier window budget does: a
// 512 MiB VPS without MemoryMax keeps at most 64 MiB of resume data, not a fixed 256 MiB.
func TestRomeTotalBufferFor(t *testing.T) {
	const mib = 1 << 20
	session := romeDefaultSessionBuffer
	for _, c := range []struct {
		goMem int64
		host  uint64
		want  int
	}{
		{math.MaxInt64, 0, romeDefaultTotalBuffer},                  // unknown host: the cap
		{math.MaxInt64, 512 * mib, 64 * mib},                        // an eighth of a small VPS
		{math.MaxInt64, 8 << 30, romeDefaultTotalBuffer},            // capped on a large host
		{math.MaxInt64, 64 * mib, max(session, romeMinTotalBuffer)}, // never below one session's bound or the floor
		{200 * mib, 8 << 30, 50 * mib},                              // GOMEMLIMIT decides when set
	} {
		if got := romeTotalBufferFor(c.goMem, c.host, session); got != c.want {
			t.Errorf("GOMEMLIMIT %d, host %d: %d MiB, want %d MiB", c.goMem, c.host, got/mib, c.want/mib)
		}
	}
	if got := romeTotalBufferFor(math.MaxInt64, 64*mib, 1*mib); got != romeMinTotalBuffer {
		t.Errorf("a tiny host: %d MiB, want the %d MiB floor", got/mib, romeMinTotalBuffer/mib)
	}
}
