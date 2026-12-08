//go:build fieldlab && advlab && linux

package speed

import (
	"testing"
	"time"
)

func TestThrottleFigures(t *testing.T) {
	const line = 20e6
	full := int64(line / 8 / 2) // bytes per 500 ms slot at the line rate
	var s []int64
	for range 40 { // 20 s at the line rate
		s = append(s, full)
	}
	for range 20 { // 10 s throttled to a twentieth
		s = append(s, full/20)
	}
	for range 60 { // back at the line rate
		s = append(s, full)
	}
	rec, ok, mb := throttleFigures(s, 20*time.Second, 40*time.Second, line)
	// The first 3 s window at ≥ 80 % starts one slot before the rate is back: five full slots and a throttled one.
	if !ok || rec != 9.5 {
		t.Fatalf("recovery %v %v, want 9.5 s", rec, ok)
	}
	if want := float64(20*(full/20)+60*full) / 1e6; mb != want {
		t.Fatalf("megabytes %v, want %v", mb, want)
	}
	// Never back: the span, not recovered.
	if rec, ok, _ := throttleFigures(s[:60], 20*time.Second, 10*time.Second, line); ok || rec != 10 {
		t.Fatalf("never recovered: %v %v", rec, ok)
	}
	// An onset between slots counts whole slots after it only.
	if _, _, mb := throttleFigures(s, 20*time.Second+100*time.Millisecond, 10*time.Second, line); mb != float64(19*(full/20))/1e6 {
		t.Fatalf("megabytes after a mid-slot onset: %v", mb)
	}
	// Not throttled at all: recovered at once.
	if rec, ok, _ := throttleFigures(s[:40], 0, 20*time.Second, line); !ok || rec != 0 {
		t.Fatalf("unthrottled: %v %v", rec, ok)
	}
}

func TestCarrierMoves(t *testing.T) {
	for session, want := range map[string]int{
		"": 0,
		"+0.0s carrier=https3 early=false granted=trm |":                                                                  0,
		"+0.0s carrier=https3 early=false | +80.2s carrier=tcp early=false |":                                             1,
		"+0.0s carrier=https3 | +8.0s carrier=tcp | +8.5s carrier=tcp granted=x | +20s carrier=https3 | +90s carrier=tcp": 2,
	} {
		if got := carrierMoves(session); got != want {
			t.Errorf("%q: %d moves, want %d", session, got, want)
		}
	}
}

func TestUDPPolicerLeavesTCP(t *testing.T) {
	u := newUDPPolicer(1_000_000, 3000)
	ip := func(proto byte, size int) []byte {
		b := make([]byte, size)
		b[0], b[9] = 0x45, proto
		copy(b[12:16], []byte{10, 0, 0, 1})
		copy(b[16:20], []byte{10, 0, 0, 2})
		return b
	}
	now := time.Now()
	if drop, _ := u.filter(ip(17, 1200), true, now); drop {
		t.Fatal("dropped before it was armed")
	}
	u.arm()
	passed := 0
	for range 10 {
		if drop, _ := u.filter(ip(17, 1200), true, now); !drop {
			passed++
		}
		if drop, _ := u.filter(ip(6, 1200), true, now); drop {
			t.Fatal("TCP was policed")
		}
	}
	if passed != 2 { // a 3000-byte bucket pays for two 1200-byte packets at one instant
		t.Fatalf("%d UDP packets passed the bucket, want 2", passed)
	}
	if drop, _ := u.filter(ip(17, 1200), false, now); drop {
		t.Fatal("the other direction shares the bucket")
	}
}
