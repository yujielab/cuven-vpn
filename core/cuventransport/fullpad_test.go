package cuventransport

import "testing"

func TestFullPadPolicy(t *testing.T) {
	p := NewFullPadPolicy(nil, nil)
	for _, c := range []struct{ size, max, want int }{
		{1388, 1452, 1452}, // a full tunnel packet fills the path
		{1252, 1452, 1452}, // the reach's edge
		{1251, 1452, 1251}, // below the reach: left alone
		{1150, 1200, 1200}, // before PMTUD
		{1000, 1200, 1000}, // below the floor
		{1452, 1452, 1452},
	} {
		if got := p.PacketSize(c.size, c.max, false); got != c.want {
			t.Errorf("PacketSize(%d, %d) = %d, want %d", c.size, c.max, got, c.want)
		}
	}
	if got := p.PacketSize(1388, 1452, true); got != 1388 {
		t.Errorf("ACK-only padded to %d", got)
	}
	off := NewFullPadPolicy(NewWirePolicy(), func() bool { return false })
	if got := off.PacketSize(1388, 1452, false); got != 1390 {
		t.Errorf("inactive policy gave %d, want the wire target 1390", got)
	}
}
