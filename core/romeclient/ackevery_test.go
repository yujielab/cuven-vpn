package romeclient

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// ack-every: off is ackEvery; a value in [64, 16384] KiB is used; anything else falls back to ackEvery.
func TestFlowAckEvery(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	for set, want := range map[string]uint64{"": 256 << 10, "builtin=off": ackEvery, "ack-every=off": ackEvery, "ack-every=1024": 1 << 20, "ack-every=64": 64 << 10,
		"ack-every=32": ackEvery, "ack-every=x": ackEvery, "ack-every=99999": ackEvery} {
		exp.Set(set)
		if got := flowAckEvery(); got != want {
			t.Errorf("%q: %d, want %d", set, got, want)
		}
	}
}
