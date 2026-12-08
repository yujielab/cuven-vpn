package wg

import (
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
	if c.ProbeCeiling != QUICProbeCeilingDefault || c.ProbeCeilingWindow != quicProbeWindow {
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
