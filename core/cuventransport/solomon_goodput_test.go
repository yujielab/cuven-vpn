package cuventransport

import (
	"testing"

	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
)

func TestSolomonGoodputSwitches(t *testing.T) {
	wasPolice, wasRome := police.Enabled(), trmRomeController
	t.Cleanup(func() {
		SetRelayCoDelShare(0)
		SetTrmRomeFlavour(false, false)
		TrmLossTolerant = nil
		police.SetEnabled(wasPolice)
		trmRomeController = wasRome
	})
	if RelayCoDelShare() != 0 || trmRomeFlavour() {
		t.Fatal("a switch is on by default")
	}
	for _, bad := range []float64{-1, 0, 1.5} {
		SetRelayCoDelShare(bad)
		if RelayCoDelShare() != 0 {
			t.Fatalf("share %v accepted", bad)
		}
	}
	SetRelayCoDelShare(0.125)
	if got := RelayCoDelShare(); got != 0.125 {
		t.Fatalf("share %v", got)
	}
	if newH3SessionQueue() == nil {
		t.Fatal("no queue")
	}

	if trmRomeController() == nil || romecc.New(romecc.LossTol) == nil {
		t.Fatal("no Rome-flavoured controller")
	}
	police.SetEnabled(false)
	sentinel := congestion.NewReno()
	trmRomeController = func() congestion.Controller { return sentinel }
	TrmLossTolerant = func() bool { return true }
	if c, _ := trmController(nil); c == sentinel {
		t.Fatal("Rome's flavour without its switch")
	}
	SetTrmRomeFlavour(true, false)
	if c, _ := trmController(nil); c != sentinel {
		t.Fatalf("controller %T with the switch on", c)
	}
	TrmLossTolerant = func() bool { return false } // -trm-cc bbr1 keeps BBRv1 whatever the switch says
	if c, _ := trmController(nil); c == sentinel {
		t.Fatal("Rome's flavour replaced -trm-cc bbr1")
	}
}

func TestParseTrmCC(t *testing.T) {
	for v, want := range map[string]*romecc.Options{
		"rome":                  {},
		"rome+drain":            {Drain: true},
		"rome+rttconfirm+drain": {Drain: true, RTTConfirm: true},
		"rome-lowq":             {Drain: true, RTTConfirm: true},
	} {
		got, ok := parseTrmCC(v)
		if !ok || *got != *want {
			t.Fatalf("%q: %+v %v", v, got, ok)
		}
	}
	for _, bad := range []string{"", "bbr1", "rome+bogus", "rome,drain", "drain"} {
		if _, ok := parseTrmCC(bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}
