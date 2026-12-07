package h3profile

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestTargetSize(t *testing.T) {
	var p Policy
	for _, c := range []struct{ min, max, want int }{
		{1200, 1452, 1452}, // near-full: padded to the datagram's size
		{90, 1452, 90},     // acknowledgement-sized: unpadded
		{1500, 1452, 1500}, // nothing to choose
	} {
		if got := p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, c.min, c.max); got != c.want {
			t.Errorf("TargetSize(%d, %d) = %d, want %d", c.min, c.max, got, c.want)
		}
	}
	for range 100 { // the middle range stays within the bounds (bucketed)
		if got := p.TargetSize(cuventransport.ServerToClient, cuventransport.Data, 500, 1452); got < 500 || got > 1452 {
			t.Fatalf("middle size %d outside [500, 1452]", got)
		}
	}
}
