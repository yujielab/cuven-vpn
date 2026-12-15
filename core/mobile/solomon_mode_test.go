package mobile

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// modeConfig is what a Cuven Solomon start over HTTPS/3 runs, from the same calls solomonSpec makes.
func modeConfig(t *testing.T, highSecurity bool) string {
	t.Helper()
	m := effectiveSolomonMode(highSecurity)
	e := NewEngine()
	cc, chooser := e.tunnelCCConfig(m.high)
	term, _ := tcpTermConfig(true, m.high)
	repair, dup := pushLossFeatures(true, m.high)
	tickets := &profileCaches{}
	e.useTicketCaches(tickets, m.high)
	return fmt.Sprintf("strict=%v tickets=%v cc=%s auto=%v carrierEngine=%v term=%v repair=%v dup=%v ackshape=%v pqInCarrier=%v rcg=%v",
		m.strictPolicy, e.tickets.caches != nil, ccLabel(int64(cc)), chooser != nil, !e.smartHigh.Load() && smartCarrier.Load(), term,
		repair, dup, ackShapeOn(m.high), m.pqInCarrier, reliableGatedConfig(true, m))
}

// TestSolomonModeEffectiveConfig pins each mode's effective configuration, with no saved ids (the app without
// experimental switches): what the engine turns on and which 实验性功能 defaults ExperimentalSet keeps.
func TestSolomonModeEffectiveConfig(t *testing.T) {
	t.Cleanup(func() { _ = SetSolomonMode(""); ExperimentalSet("", "", "") })
	for _, c := range []struct {
		name, mode, conditions string
		highSecurity           bool
		want                   string
		on, off                []string
	}{
		{name: "legacy 标准", conditions: "cuven,https3",
			want: "strict=false tickets=true cc=auto auto=true carrierEngine=true term=true repair=true dup=true ackshape=true pqInCarrier=false rcg=false",
			on:   []string{experimentTCPTerm, experimentFastResume, experimentACKShape}},
		// Before the mode API the extension passes highSecurity = profile.strict: 智能 runs as 高安全.
		{name: "legacy 智能", conditions: "cuven,https3,smart", highSecurity: true,
			want: "strict=true tickets=false cc=newreno auto=false carrierEngine=false term=false repair=false dup=false ackshape=false pqInCarrier=true rcg=false",
			off:  []string{experimentTCPTerm, experimentUDPTerm, experimentFastResume, experimentACKShape}},
		{name: "legacy 高安全", conditions: "cuven,https3,high", highSecurity: true,
			want: "strict=true tickets=false cc=newreno auto=false carrierEngine=false term=false repair=false dup=false ackshape=false pqInCarrier=true rcg=false",
			off:  []string{experimentTCPTerm, experimentFastResume, experimentACKShape}},
		{name: "标准", mode: "standard", conditions: "cuven,https3",
			want: "strict=false tickets=true cc=auto auto=true carrierEngine=true term=true repair=true dup=true ackshape=true pqInCarrier=false rcg=false",
			on:   []string{experimentTCPTerm, experimentFastResume, experimentACKShape}},
		// 智能: relay-blind, its carrier engine and 自动 controller on, and the defaults it does not exclude.
		{name: "智能", mode: "smart", conditions: "cuven,https3,smart", highSecurity: true,
			want: "strict=true tickets=true cc=auto auto=true carrierEngine=true term=false repair=true dup=true ackshape=true pqInCarrier=true rcg=false",
			on:   []string{experimentFastResume, experimentACKShape, experimentCoalesce},
			off:  []string{experimentTCPTerm, experimentUDPTerm, experimentEarlySettings}},
		// The app's conditions may still say only cuven,https3: the mode alone makes it 智能.
		{name: "智能 by the mode alone", mode: "smart", conditions: "cuven,https3",
			want: "strict=true tickets=true cc=auto auto=true carrierEngine=true term=false repair=true dup=true ackshape=true pqInCarrier=true rcg=false",
			on:   []string{experimentFastResume, experimentACKShape},
			off:  []string{experimentTCPTerm, experimentUDPTerm}},
		{name: "高安全", mode: "high", conditions: "cuven,https3,high", highSecurity: true,
			want: "strict=true tickets=false cc=newreno auto=false carrierEngine=false term=false repair=false dup=false ackshape=false pqInCarrier=true rcg=false",
			off:  []string{experimentTCPTerm, experimentFastResume, experimentACKShape}},
		// The strictest wins: a 高安全 profile is never run as 智能 or 标准 because of the mode.
		{name: "智能 mode, 高安全 conditions", mode: "smart", conditions: "cuven,https3,high", highSecurity: true,
			want: "strict=true tickets=false cc=newreno auto=false carrierEngine=false term=false repair=false dup=false ackshape=false pqInCarrier=true rcg=false",
			off:  []string{experimentTCPTerm, experimentFastResume, experimentACKShape}},
		{name: "标准 mode, 智能 conditions", mode: "standard", conditions: "cuven,https3,smart",
			want: "strict=true tickets=true cc=auto auto=true carrierEngine=true term=false repair=true dup=true ackshape=true pqInCarrier=true rcg=false",
			off:  []string{experimentTCPTerm, experimentUDPTerm}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := SetSolomonMode(c.mode); err != nil {
				t.Fatal(err)
			}
			on := strings.Split(ExperimentalSet("", "", c.conditions), ",")
			if got := modeConfig(t, c.highSecurity); got != c.want {
				t.Errorf("config\n got %s\nwant %s", got, c.want)
			}
			for _, id := range c.on {
				if !slices.Contains(on, id) {
					t.Errorf("%s off; on: %v", id, on)
				}
			}
			for _, id := range c.off {
				if slices.Contains(on, id) {
					t.Errorf("%s on; on: %v", id, on)
				}
			}
		})
	}
}

// TestSolomonModeOrder: SetSolomonMode after ExperimentalSet applies that call again under the new mode.
func TestSolomonModeOrder(t *testing.T) {
	t.Cleanup(func() { _ = SetSolomonMode(""); ExperimentalSet("", "", "") })
	_ = SetSolomonMode("")
	if on := ExperimentalSet("", "", "cuven,https3,smart"); strings.Contains(on, experimentFastResume) {
		t.Fatalf("legacy 智能 turned fast-resume on: %s", on)
	}
	if err := SetSolomonMode("smart"); err != nil {
		t.Fatal(err)
	}
	if !experimentOn(experimentFastResume) || !experimentOn(experimentACKShape) || experimentOn(experimentTCPTerm) {
		t.Fatal("SetSolomonMode after ExperimentalSet did not apply the mode")
	}
	if err := SetSolomonMode("fast"); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if solomonMode.Load() != solomonModeSmart {
		t.Fatal("an unknown mode changed the mode")
	}
}

// TestSolomonModeSmartExclusions: every row that excludes 智能 says, under the mode, either why it still does
// (smartExclusions) or that it excluded 智能 only because 智能 ran as 高安全 (smartAdmitted); never both.
func TestSolomonModeSmartExclusions(t *testing.T) {
	for _, e := range experiments {
		if !slices.Contains(e.Excludes, experimentNeedsSmart) {
			if smartExclusions[e.ID] != "" || smartAdmitted[e.ID] {
				t.Errorf("%s: listed but does not exclude 智能", e.ID)
			}
			continue
		}
		if (smartExclusions[e.ID] != "") == smartAdmitted[e.ID] {
			t.Errorf("%s excludes 智能: give it a reason in smartExclusions or admit it in smartAdmitted", e.ID)
		}
		if got := slices.Contains(e.modeExcludes(), experimentNeedsSmart); got != (smartExclusions[e.ID] != "") {
			t.Errorf("%s: modeExcludes keeps 智能 %v", e.ID, got)
		}
	}
}

func ccLabel(cc int64) string {
	if name := ccName(cc); name != "" {
		return name
	}
	return "auto"
}

// Exercise the config handed to the real transport. A legacy 智能 start
// also passes highSecurity=true, but shares none of 高安全's stream delay.
func TestSolomonReliableDownload(t *testing.T) {
	t.Cleanup(func() { _ = SetSolomonMode(""); ExperimentalSet("", "", "") })
	for _, tc := range []struct {
		name, mode, conditions string
		strict, https, want    bool
		gated                  bool // ReliableGated with the lab's opt-in: 智能 over HTTPS/3 only, never beside ReliableDownload
	}{
		{"legacy 高安全", "", "cuven,https3,high", true, true, true, false},
		{"legacy 智能", "", "cuven,https3,smart", true, true, false, false},
		{"高安全", "high", "cuven,https3", false, true, true, false},
		{"智能", "smart", "cuven,https3", true, true, false, true},
		{"标准", "standard", "cuven,https3", false, true, false, false},
		{"strictest wins", "smart", "cuven,https3,high", true, true, true, false},
		{"raw UDP", "high", "cuven,rawudp,high", true, false, false, false},
		{"智能 raw UDP", "smart", "cuven,rawudp", true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(wg.LabOffEnv, "")
			if err := SetSolomonMode(tc.mode); err != nil {
				t.Fatal(err)
			}
			ExperimentalSet("", "", tc.conditions)
			var got wg.Config
			hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
				got = cfg
				return &recordingTunnel{}, nil
			})
			start := func(want bool) {
				t.Helper()
				engine := NewEngine()
				defer engine.Stop()
				if err := engine.StartWireGuard("relay.example:443", "private", "public", "psk", "relay", 1380,
					false, tc.strict, tc.https, "relay.example", "", 0); err != nil {
					t.Fatal(err)
				}
				if got.ReliableDownload != want {
					t.Errorf("ReliableDownload = %v, want %v", got.ReliableDownload, want)
				}
				if want && (got.TunnelCC != wg.TunnelCCNewReno || got.CCChooser != nil ||
					got.TCPTermination || got.UDPTermination || !got.PQEarlyIfGranted || !got.PQInCarrierOnly) {
					t.Error("reliable download changed 高安全 upload, termination or key rotation")
				}
			}
			start(tc.want)
			if got.ReliableGated {
				t.Error("ReliableGated without the lab's opt-in: smart-rcg is held, off by default")
			}
			wg.EnableSmartGatedCarriage(true)
			t.Cleanup(func() { wg.EnableSmartGatedCarriage(false) })
			start(tc.want)
			if got.ReliableGated != tc.gated || got.ReliableGated && (got.ReliableDownload || !got.LossRepair || got.TCPTermination) {
				t.Errorf("ReliableGated = %v, want %v (download %v, repair %v, term %v)", got.ReliableGated, tc.gated,
					got.ReliableDownload, got.LossRepair, got.TCPTermination)
			}
			if tc.want {
				t.Setenv(wg.LabOffEnv, "rc")
				start(false)
			}
			if tc.gated {
				wg.EnableSmartGatedCarriage(false)
				start(false)
				if got.ReliableGated {
					t.Error("ReliableGated after the opt-in was turned off")
				}
			}
		})
	}
}
