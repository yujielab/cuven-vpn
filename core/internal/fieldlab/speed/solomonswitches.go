//go:build fieldlab && advlab && linux

package speed

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// applySolomonSwitches turns on the switches a Solomon row names through its Env (and LossTolerantCC from its
// config). It must run after mobile.ExperimentalSet, which turns every 实验性功能 it was not given off, its rows
// driving some of these same switches (lossrepair, outage-recover, block-switch, no-timewait): applied before it, a
// switch was silently reset (the reconnect session's finding, 12/9).
func applySolomonSwitches(c solomonConfig) {
	// Track switches an A/B row turns on: 隧道丢包修复 and quic-go patch 28's ACK decimation.
	if os.Getenv("CUVEN_LOSSREPAIR") == "1" {
		wg.EnableLossRepair(true)
	}
	if os.Getenv("CUVEN_QUIC_ACKDEC") == "1" {
		wg.SetQUICAckDecimation(true)
	}
	switch os.Getenv("CUVEN_R18_RC") { // R18 robustness: reliable carriage (wg/reliable.go)
	case "1":
		wg.SetReliableCarriage(true)
	case "force":
		wg.LabForceReliableCarriage()
	case "ord":
		wg.SetOrderedRepair(true)
	}
	if p := os.Getenv("CUVEN_R18_DEBUG"); p != "" { // a lab aid: one line per second per carrier
		wg.LabReliableDebug(p)
	}
	if n, err := strconv.Atoi(os.Getenv("CUVEN_R18_MIN")); err == nil { // lab: 0 orders every Data message
		cuventransport.SetReliableMin(n)
	}
	if n, err := strconv.Atoi(os.Getenv("CUVEN_R18_AQM")); err == nil { // lab: the reliable sender's CoDel RTT scale
		cuventransport.SetReliableAQMScale(n)
	}
	if os.Getenv("CUVEN_R18_LTCC") == "1" { // control arm: the loss-tolerant upload controller alone
		wg.LabLossTolerantUplink(true)
	}
	if os.Getenv("CUVEN_R18_GAPHOLD") == "1" { // Solomon loss: hold data sent between carriers (wg/gap_hold.go)
		wg.EnableGapHold(true)
	}
	if c.LossTolerantCC != nil {
		wg.LossTolerantCC(*c.LossTolerantCC)
	}
	// r18 latency's proposals, each off unless its row's Env turns it on.
	// The stealth cell: the browser-template opening (wg/browser_opening.go).
	if os.Getenv("CUVEN_BROWSER_OPENING") == "1" {
		wg.SetBrowserOpening(true)
	}
	if os.Getenv("CUVEN_BROWSER_FLIGHT") == "1" { // with CUVEN_BROWSER_OPENING; the relay's half is -browser-answer
		wg.SetBrowserFlight(true)
	}
	if os.Getenv("CUVEN_TRM_EARLY_WINDOW") == "1" {
		wg.SetTCPTermEarlyWindow(true)
	}
	// r18 cold connect: the speculative first flight. CUVEN_SPECULATIVE=1 turns the switch on;
	// CUVEN_SPECULATIVE_GRANTED=1 is the app's remembered bit ("this relay granted spc last time").
	if os.Getenv("CUVEN_SPECULATIVE") == "1" {
		mobile.SetSpeculativeFirstFlight(true)
	}
	if os.Getenv("CUVEN_SPECULATIVE_GRANTED") == "1" {
		mobile.SetRelayGrantedSpeculative(true)
	}
	// 断网快速恢复 (Solomon reconnect track): the carrier's probe ceiling in ms (quic-go patch 37); the relay's side is
	// relay:-quic-probe-ceiling=ms.
	if ms, err := strconv.Atoi(os.Getenv("CUVEN_QUIC_PROBE_CEILING")); err == nil && ms > 0 {
		wg.SetQUICProbeCeiling(time.Duration(ms) * time.Millisecond)
	}
	// 封锁快速切换 (Solomon reconnect track): a stall's pre-dial dials TCP too, the 500 ms stall floor, and TCP-TERM's
	// sends arm the stall watchdog.
	if os.Getenv("CUVEN_STALL_TCP_LEG") == "1" {
		wg.EnableStallTCPLeg(true)
	}
	if os.Getenv("CUVEN_FAST_STALL") == "1" {
		wg.EnableFastStall(true)
	}
	if os.Getenv("CUVEN_TERM_WATCH") == "1" {
		wg.EnableTermWatch(true)
	}
	// The 68 s page stall: the netstack keeps no TIME_WAIT (tunnel.SetNoTimeWait). On by default;
	// CUVEN_NO_TIMEWAIT=0 keeps gVisor's 60 s (a row of the old behaviour).
	switch os.Getenv("CUVEN_NO_TIMEWAIT") {
	case "1":
		tunnel.SetNoTimeWait(true)
	case "0":
		tunnel.SetNoTimeWait(false)
	}
}

// solomonSwitches is the effective state of a Solomon client at the start of a run: what ExperimentalSet turned on,
// every CUVEN_* key in its environment, and what the switches' getters report.
type solomonSwitches struct {
	Experiments string            `json:"experiments"`
	Env         map[string]string `json:"env"`
	Effective   map[string]string `json:"effective"`
}

func currentSolomonSwitches(exp string) solomonSwitches {
	s := solomonSwitches{Experiments: exp, Env: map[string]string{}, Effective: wg.LabSwitches()}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "CUVEN_") {
			s.Env[k] = v
		}
	}
	s.Effective["tunnel.no-timewait"] = strconv.FormatBool(tunnel.NoTimeWait())
	// The app's remembered spc grant (mobile.SetRelayGrantedSpeculative) has no package-level getter: env
	// CUVEN_SPECULATIVE_GRANTED records it, and the carrier line's granted=…+spc the relay's grant.
	s.Effective["solcc"] = fmt.Sprintf("%+v", solcc.Current())
	// UDP-TERM's loss repair (cuventransport/udpterm_fec.go): "" off, "1" on, "always" with the gate held on.
	s.Effective["cuventransport.udpfec"] = cuventransport.UDPTermFECSwitch
	return s
}

// line is the state on one line, keys sorted.
func (s solomonSwitches) line() string {
	var env, eff []string
	for k, v := range s.Env {
		env = append(env, k+"="+v)
	}
	for k, v := range s.Effective {
		eff = append(eff, k+"="+v)
	}
	slices.Sort(env)
	slices.Sort(eff)
	return fmt.Sprintf("switches: experiments [%s] env [%s] effective [%s]", s.Experiments, strings.Join(env, " "), strings.Join(eff, " "))
}

// dumpSolomonSwitches writes the effective state to stderr, to the carrier-state log (CarrierStateFile, which the
// matrix records in each run's Session, so every run's JSON says what was on) and, with FIELDLAB_SPEED_STATS, to
// switches-<pid>.json there.
func dumpSolomonSwitches(exp string) {
	s := currentSolomonSwitches(exp)
	fmt.Fprintf(os.Stderr, "fieldlab solomon: %s\n", s.line())
	if f, err := os.OpenFile(CarrierStateFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(f, "+0.0s %s\n", s.line())
		f.Close()
	}
	if dir := os.Getenv("FIELDLAB_SPEED_STATS"); dir != "" {
		if b, err := json.MarshalIndent(s, "", "  "); err == nil {
			_ = os.WriteFile(fmt.Sprintf("%s/switches-%d.json", dir, os.Getpid()), b, 0o644)
		}
	}
}
