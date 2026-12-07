package mobile

import (
	"testing"
	"time"
)

// TestCCAutoUnseenStartsLossTolerant: with ccUnseenLossTolerant, a network 自动 has not seen starts on the lossy
// uploader, keeps it on a lossy path without spending its switch, and moves to the clean pick after ccCleanWindows
// clean, short windows. Off, an unseen network starts on the clean pick as before.
func TestCCAutoUnseenStartsLossTolerant(t *testing.T) {
	savedOn, savedClean, savedLossy := ccUnseenLossTolerant, ccClean, ccLossyLong
	t.Cleanup(func() { ccUnseenLossTolerant, ccClean, ccLossyLong = savedOn, savedClean, savedLossy })
	ccClean, ccLossyLong = tunnelCCBBR3, tunnelCCBBR1

	ccUnseenLossTolerant = false
	var off ccAuto
	if got := off.choice("n"); got != tunnelCCBBR3 {
		t.Fatalf("off: unseen network starts on %d, want the clean pick", got)
	}

	ccUnseenLossTolerant = true
	var a ccAuto
	at := time.Unix(1_800_000_000, 0)
	if got := a.choice("n"); got != tunnelCCBBR1 {
		t.Fatalf("unseen network starts on %d, want the lossy uploader", got)
	}
	// Lossy, long windows: the choice stays, and no switch is spent.
	for range 3 {
		at = at.Add(10 * time.Second)
		if choice, changed := a.observe("lossy", ccTestWindow(100, 80*time.Millisecond, false), at); changed || choice != tunnelCCBBR1 {
			t.Fatalf("lossy path: choice %d, changed %v", choice, changed)
		}
	}
	if a.switchCount() != 0 {
		t.Fatalf("%d switches on a lossy path that started on the lossy uploader", a.switchCount())
	}
	// Clean, short windows: the clean pick after ccCleanWindows of them.
	for i := 1; i <= ccCleanWindows; i++ {
		at = at.Add(10 * time.Second)
		choice, changed := a.observe("clean", ccTestWindow(0, 20*time.Millisecond, false), at)
		if want := i == ccCleanWindows; changed != want {
			t.Fatalf("clean window %d: changed %v, want %v (choice %d)", i, changed, want, choice)
		}
	}
	if got := a.choice("clean"); got != tunnelCCBBR3 {
		t.Fatalf("clean network after %d clean windows: %d, want the clean pick", ccCleanWindows, got)
	}
	// Leaving the start pick spent no switch interval: the network turning lossy moves it at once.
	for i := 1; i <= ccLossyNeeded; i++ {
		at = at.Add(10 * time.Second)
		choice, changed := a.observe("clean", ccTestWindow(100, 80*time.Millisecond, false), at)
		if want := i == ccLossyNeeded; changed != want || (want && choice != tunnelCCBBR1) {
			t.Fatalf("lossy window %d after the clean classification: choice %d, changed %v", i, choice, changed)
		}
	}
}

// cleanStart pins the start pick to ccClean for a test of 自动's steady-state rule written before
// ccUnseenLossTolerant; TestCCAutoUnseenStartsLossTolerant covers the start pick itself.
func cleanStart(t *testing.T) {
	t.Helper()
	saved := ccUnseenLossTolerant
	ccUnseenLossTolerant = false
	t.Cleanup(func() { ccUnseenLossTolerant = saved })
}
