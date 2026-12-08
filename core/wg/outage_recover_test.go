package wg

import (
	"github.com/yujielab/cuven-vpn/core/netpath"

	"testing"
	"time"
)

// TestQUICProbeCeilingConfig: the switch sets the carrier's ceiling for dials made afterwards; off is quic-go's backoff.
func TestQUICProbeCeilingConfig(t *testing.T) {
	if c := https3ClientQUICConfig(https3Options{}); c.ProbeCeiling != 0 {
		t.Fatalf("ceiling while off: %v", c.ProbeCeiling)
	}
	SetQUICProbeCeiling(QUICProbeCeilingDefault)
	t.Cleanup(func() { SetQUICProbeCeiling(0) })
	c := https3ClientQUICConfig(https3Options{})
	if c.ProbeCeiling != QUICProbeCeilingDefault || c.ProbeCeilingWindow != quicProbeWindow ||
		c.ProbeCeilingJitter != QUICProbeCeilingDefault/quicProbeJitterDivisor {
		t.Fatalf("ceiling %v window %v", c.ProbeCeiling, c.ProbeCeilingWindow)
	}
	SetQUICProbeCeiling(-time.Second)
	if c := https3ClientQUICConfig(https3Options{}); c.ProbeCeiling != 0 {
		t.Fatalf("negative ceiling: %v", c.ProbeCeiling)
	}
}

// TestOutageRecoverBlackout: with the ceiling on both ends, a download through a 3 s blackout on an 80 ms path goes on
// within a few hundred ms of the path's return (quic-go's backoff alone: about 800 ms more, TestOutageLab), and the
// relay's probes reach the wire during the blackout.
func TestOutageRecoverBlackout(t *testing.T) {
	if testing.Short() {
		t.Skip("a 3 s blackout")
	}
	was := testHTTPS3Options
	t.Cleanup(func() { testHTTPS3Options = was; SetQUICProbeCeiling(0) })
	testHTTPS3Options.ProbeCeiling = QUICProbeCeilingDefault
	SetQUICProbeCeiling(QUICProbeCeilingDefault)
	stall, wire := outageBlackout(t, 80*time.Millisecond, 3*time.Second)
	t.Logf("stall beyond the blackout %.0f ms; during it %s", stall, wire)
	if stall > 450 {
		t.Fatalf("stall beyond the blackout %.0f ms, want at most 450", stall)
	}
}

// TestStallTCPLegBlock: with 封锁快速切换 (and the fast stall floor) a running tunnel whose network starts dropping UDP
// answers again on the relay's TCP carrier within 1.8 s on an 80 ms path (without them: about 2.8 s, TestBlockLab).
func TestStallTCPLegBlock(t *testing.T) {
	if testing.Short() {
		t.Skip("a carrier swap over a delayed path")
	}
	EnableStallTCPLeg(true)
	EnableFastStall(true)
	t.Cleanup(func() { EnableStallTCPLeg(false); EnableFastStall(false) })
	ms, carrier := blockRun(t, 40*time.Millisecond)
	t.Logf("%.0f ms to the next answer, on %s", ms, carrier)
	if carrier != "tcp" || ms > 1800 {
		t.Fatalf("%.0f ms on %s, want at most 1800 on tcp", ms, carrier)
	}
}

// TestCoverPauseReconnect: with the relay granting cover and -cover-pause-silent, a tunnel whose path was cut both
// ways for 5 s answers within about one round trip of the path's return (80 ms path; quic-go's backoff alone, with
// the cover filling the relay's window: about 1.6 s, TestOutageLab).
func TestCoverPauseReconnect(t *testing.T) {
	if testing.Short() {
		t.Skip("a 5 s outage")
	}
	was := testHTTPS3Options
	t.Cleanup(func() { testHTTPS3Options = was })
	testHTTPS3Options.MaxCoverLevel = 2
	testHTTPS3Options.CoverPauseSilent = true
	t.Setenv("CUVEN_OUTAGE_OBF", "1")
	ms, wire := outageReconnect(t, 80*time.Millisecond, 5*time.Second)
	t.Logf("%.0f ms after the path's return; during the outage %s", ms, wire)
	if ms > 300 {
		t.Fatalf("%.0f ms after the path's return, want at most 300", ms)
	}
}

// TestTermWatch: with term-watch a TCP-TERM send arms the stall watchdog, so a path that answers nothing is reported
// as a stall; without it the send is not counted (shipped 标准: the lab saw no stall for 19 s after a UDP block).
func TestTermWatch(t *testing.T) {
	stalled := func(on bool) bool {
		EnableTermWatch(on)
		t.Cleanup(func() { EnableTermWatch(false) })
		ch := make(chan struct{}, 1)
		m := &carrierManager{}
		m.watchdog = netpath.NewWatchdog(func() uint64 { return 0 }, func() (time.Duration, time.Duration) { return 0, 0 },
			func() {
				select {
				case ch <- struct{}{}:
				default:
				}
			})
		defer m.watchdog.Stop()
		m.noteTermSend()
		select {
		case <-ch:
			return true
		case <-time.After(3 * time.Second):
			return false
		}
	}
	if stalled(false) {
		t.Fatal("a TCP-TERM send armed the watchdog without term-watch")
	}
	if !stalled(true) {
		t.Fatal("no stall reported after a TCP-TERM send with term-watch")
	}
	var m *carrierManager
	m.noteTermSend() // no manager: nothing
}
