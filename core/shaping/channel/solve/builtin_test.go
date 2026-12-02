package solve

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/train"

	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

// TestBuiltinTables evaluates the shipped integer tables exactly: on every
// fixture prior they never leak more than default padding, and on the lab
// prior each gains at least 0.3 bit of length uncertainty for at most 5.1
// points of added padding.
func TestBuiltinTables(t *testing.T) {
	f, data, err := channel.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("digest %x", channel.Digest(data))
	priors := fixtures(30)
	for _, tb := range f.Tables {
		c := FromTable(tb)
		if err := c.Validate(); err != nil {
			t.Fatalf("limit %d: %v", tb.Limit, err)
		}
		for i, p := range priors {
			r, err := Evaluate(p, c)
			if err != nil {
				t.Fatal(err)
			}
			if r.IW > r.ID+1e-9 {
				t.Fatalf("limit %d fixture %d: I(T;W) %.12f > I(T;D) %.12f", tb.Limit, i, r.IW, r.ID)
			}
		}
		r, _ := Evaluate(labUp(), c)
		if r.HTW()-r.HTD() < 0.3 || r.PadW-r.PadD > 0.051 {
			t.Errorf("limit %d: H(T|W) %.3f vs %.3f, added padding %.4f", tb.Limit, r.HTW(), r.HTD(), r.PadW-r.PadD)
		}
	}
}

// TestBuiltinDownTables: the relay's downstream tables (U6) never leak more
// than default padding on any fixture, and add at most 6 points of padding on
// the downstream lab prior.
func TestBuiltinDownTables(t *testing.T) {
	f, _, err := channel.BuiltinDown()
	if err != nil {
		t.Fatal(err)
	}
	down := priorOf(train.LabPrior(1, 120_000, cuventransport.ServerToClient))
	for _, tb := range f.Tables {
		c := FromTable(tb)
		for i, p := range fixtures(30) {
			r, err := Evaluate(p, c)
			if err != nil {
				t.Fatal(err)
			}
			if r.IW > r.ID+1e-9 {
				t.Fatalf("limit %d fixture %d leaks more than default padding", tb.Limit, i)
			}
		}
		r, _ := Evaluate(down, c)
		t.Logf("limit %d: H(T|D) %.3f -> H(T|W) %.3f, padding %.1f%% -> %.1f%%", tb.Limit, r.HTD(), r.HTW(), 100*r.PadD, 100*r.PadW)
		if r.PadW-r.PadD > 0.06 || r.HTW() < r.HTD() {
			t.Errorf("limit %d: added padding %.4f", tb.Limit, r.PadW-r.PadD)
		}
	}
}
