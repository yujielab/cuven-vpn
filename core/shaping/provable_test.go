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
