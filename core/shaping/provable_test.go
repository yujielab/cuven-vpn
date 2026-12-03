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

// TestProvableKeepsTheFloor: for every limit in [48, 1452] and every
// unpadded length, no size is below BucketFloor and none with room is sent
// unpadded (W1's promise).
func TestProvableKeepsTheFloor(t *testing.T) {
	p, err := NewProvable()
	if err != nil {
		t.Fatal(err)
	}
	var padded, unpadded int64
	for limit := 48; limit <= 1452; limit++ {
		for minWire := 48; minWire <= limit; minWire++ {
			{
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
	t.Logf("padding over uniform lengths, limits 48-1452: %.1f %% of unpadded bytes", 100*float64(padded)/float64(unpadded))
}

func BenchmarkProvableTargetSize(b *testing.B) {
	p, err := NewProvable()
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, 100, 1452)
	}
}

func TestProvableNoAllocs(t *testing.T) {
	p, err := NewProvable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]int{{100, 1452}, {1370, 1402}} {
		if n := testing.AllocsPerRun(1000, func() { p.TargetSize(cuventransport.ClientToServer, cuventransport.Data, c[0], c[1]) }); n != 0 {
			t.Fatalf("TargetSize(%d, %d) allocates %v", c[0], c[1], n)
		}
	}
}

// TestFloorCostUniform logs the padding over uniform lengths at limits 1200
// to 1452 with and without the floor map (built-in budget), for the doc.
func TestFloorCostUniform(t *testing.T) {
	f, _, err := channel.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var pct [2]float64
	for i, floor := range []bool{false, true} {
		p, err := channel.New(f)
		if err != nil {
			t.Fatal(err)
		}
		p.SetFloor(floor)
		var padded, unpadded float64
		for limit := 1200; limit <= 1452; limit++ {
			for minWire := 48; minWire <= limit; minWire += 3 {
				for range 2 {
					_, w := p.DrawAndChoose(cuventransport.ClientToServer, minWire, limit)
					padded += float64(w - minWire)
					unpadded += float64(minWire)
				}
			}
		}
		pct[i] = 100 * padded / unpadded
	}
	t.Logf("uniform lengths, limits 1200-1452: padding %.1f %% without the floor, %.1f %% with it", pct[0], pct[1])
}
