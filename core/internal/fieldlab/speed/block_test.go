//go:build fieldlab && advlab && linux

package speed

import "testing"

// TestIPProto: the block cells' filter reads IPv4's protocol and IPv6's next header; anything else is 0.
func TestIPProto(t *testing.T) {
	v4 := make([]byte, 20)
	v4[0], v4[9] = 0x45, 17
	v6 := make([]byte, 40)
	v6[0], v6[6] = 0x60, 6
	for _, c := range []struct {
		pkt  []byte
		want byte
	}{{v4, 17}, {v6, 6}, {v4[:10], 0}, {nil, 0}, {make([]byte, 40), 0}} {
		if got := ipProto(c.pkt); got != c.want {
			t.Fatalf("ipProto(% x) = %d, want %d", c.pkt, got, c.want)
		}
	}
}
