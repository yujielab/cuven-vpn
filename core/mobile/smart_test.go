package mobile

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// A policer (one direction lossy, the other clean, no RTT inflation) twice in a row moves the network to TCP for
// smartHold; random loss in both directions, or loss with an inflated RTT (congestion), does not; networks are
// separate; the hold expires.
func TestSmartCarrierRule(t *testing.T) {
	smartFastPolicer.Store(true)
	defer smartFastPolicer.Store(false)
	var s smartState
	now := time.Unix(5000, 0)
	clean := wg.WindowView{SRTT: 50 * time.Millisecond}
	policed := wg.WindowView{DownLoss: 0.12, DownLost: 80, UpLoss: 0, SRTT: 55 * time.Millisecond}
	random := wg.WindowView{DownLoss: 0.08, DownLost: 60, UpLoss: 0.06, UpLost: 30, SRTT: 52 * time.Millisecond}
	congested := wg.WindowView{DownLoss: 0.1, DownLost: 70, SRTT: 200 * time.Millisecond}
	s.observe("wifi", clean, false, now)
	for _, w := range []wg.WindowView{random, congested, random, policed} {
		s.observe("wifi", w, false, now)
	}
	if c, _ := s.current("wifi", now); c != wg.CarrierNone {
		t.Fatalf("random loss, congestion or one policed window chose %v", c)
	}
	s.observe("wifi", policed, false, now)
	if c, why := s.current("wifi", now); c != wg.CarrierTCP || why != "policed UDP" {
		t.Fatalf("two policed windows: %v %q", c, why)
	}
	if c, _ := s.current("lte", now); c != wg.CarrierNone {
		t.Fatal("the choice leaked to another network")
	}
	if c, _ := s.current("wifi", now.Add(smartHold)); c != wg.CarrierNone {
		t.Fatal("the hold did not expire")
	}
	s.observe("lte", wg.WindowView{}, true, now)
	if c, why := s.current("lte", now); c != wg.CarrierTCP || why != "tcp-better verdict" {
		t.Fatalf("tcp-better verdict: %v %q", c, why)
	}
}
