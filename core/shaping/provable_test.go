package shaping

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

func TestProvable(t *testing.T) {
	p, err := NewProvable()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20000 {
		minWire := 60 + i%1300
		w := p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, 1452)
		if w < minWire || w > 1452 {
			t.Fatalf("size %d for %d", w, minWire)
		}
	}
	s := p.Stats()
	if s.Module || s.Draws == 0 || !s.Meter.Shown || s.Meter.WireLow < s.Meter.DefaultLow {
		t.Fatalf("stats %+v", s)
	}
	p.Reset()
	if p.Stats().Meter.N != 0 {
		t.Fatal("meter not cleared")
	}
	p.SetLowDataMode(true)
	for range 1000 {
		if w := p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, 1452); w != 128 && w != 192 {
			t.Fatalf("low data mode sent %d, not a default draw", w)
		}
	}
}

func TestUseChannel(t *testing.T) {
	defer UseChannel(nil)
	if err := UseChannel([]byte("not a channel")); err == nil {
		t.Fatal("garbage accepted")
	}
	_, data, _ := channel.BuiltinDown()
	if err := UseChannel(data); err != nil {
		t.Fatal(err)
	}
	p, err := NewProvable()
	if err != nil || !p.Stats().Module {
		t.Fatalf("module tables not used: %v", err)
	}
	UseChannel(nil)
	if p, _ := NewProvable(); p.Stats().Module {
		t.Fatal("built-in not restored")
	}
}

// TestProvableFailsClosed: built-in tables that fail their checks fail
// NewProvable, so mode 1 fails the connection instead of padding with
// anything else (SPEC11 opt-in).
func TestProvableFailsClosed(t *testing.T) {
	defer func() { builtinChannel = channel.Builtin }()
	builtinChannel = func() (*channel.File, []byte, error) {
		_, data, _ := channel.Builtin()
		bad := append([]byte(nil), data...)
		bad[len(bad)-1] ^= 1
		f, err := channel.Parse(bad)
		return f, bad, err
	}
	if p, err := NewProvable(); err == nil || p != nil {
		t.Fatal("corrupt built-in tables did not fail NewProvable")
	}
}

// TestProvableKeepsTheFloor: for every limit in [1200, 1452] no size is below
// BucketFloor, and none with room is sent unpadded (W1's promise), over
// every unpadded length.
func TestProvableKeepsTheFloor(t *testing.T) {
	p, err := NewProvable()
	if err != nil {
		t.Fatal(err)
	}
	var padded, unpadded int64
	for limit := 1200; limit <= 1452; limit++ {
		for minWire := 48; minWire <= limit; minWire += 3 {
			for range 2 {
				w := p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, minWire, limit)
				floor := BucketFloor(minWire, limit)
				if w < floor || w > limit {
					t.Fatalf("limit %d minWire %d: %d outside [%d, %d]", limit, minWire, w, floor, limit)
				}
				if w == minWire && minWire < limit && floor != minWire {
					t.Fatalf("limit %d minWire %d: sent unpadded", limit, minWire)
				}
				padded += int64(w - minWire)
				unpadded += int64(minWire)
			}
		}
	}
	t.Logf("padding over uniform lengths, limits 1200-1452: %.1f %% of unpadded bytes", 100*float64(padded)/float64(unpadded))
}
