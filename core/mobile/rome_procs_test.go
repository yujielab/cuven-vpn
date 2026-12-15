package mobile

import (
	"runtime"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// rome-cpu: the procs switch sets GOMAXPROCS while Rome backends run and restores it after the last one closes;
// without the switch nothing changes.
func TestRomeProcsSwitch(t *testing.T) {
	before := runtime.GOMAXPROCS(0)
	t.Cleanup(func() { exp.Set(""); runtime.GOMAXPROCS(before) })
	want := 3
	if before == 3 {
		want = 2
	}

	exp.Set("")
	release := romeProcsAcquire()
	if got := runtime.GOMAXPROCS(0); got != before {
		t.Fatalf("switch off: GOMAXPROCS %d, want %d", got, before)
	}
	release()

	exp.Set("procs=" + string(rune('0'+want)))
	first := romeProcsAcquire()
	second := romeProcsAcquire() // a second backend (a protocol switch's drain beside a new session)
	if got := runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("procs=%d: GOMAXPROCS %d", want, got)
	}
	first()
	first() // idempotent
	if got := runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("one backend still runs: GOMAXPROCS %d, want %d", got, want)
	}
	second()
	if got := runtime.GOMAXPROCS(0); got != before {
		t.Fatalf("after the last backend: GOMAXPROCS %d, want %d", got, before)
	}

	for _, bad := range []string{"procs", "procs=0", "procs=x"} {
		exp.Set(bad)
		r := romeProcsAcquire()
		if got := runtime.GOMAXPROCS(0); got != before {
			t.Fatalf("%s: GOMAXPROCS %d, want %d", bad, got, before)
		}
		r()
	}
}
