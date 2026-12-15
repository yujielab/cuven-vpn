package cuventransport

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// ack-every-relay: off is romeAckEvery; a value in [64, 16384] KiB is used; anything else falls back.
func TestRomeAckThreshold(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	for set, want := range map[string]uint64{"": 192 << 10, "builtin=off": romeAckEvery, "ack-every-relay=192": 192 << 10,
		"ack-every-relay=8": romeAckEvery, "ack-every-relay=": romeAckEvery} {
		exp.Set(set)
		if got := romeAckThreshold(); got != want {
			t.Errorf("%q: %d, want %d", set, got, want)
		}
	}
}
