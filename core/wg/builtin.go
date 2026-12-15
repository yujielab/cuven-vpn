package wg

import (
	"os"
	"strings"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// Solomon's built-in defaults (owner, SGT 12/9: no experimental switches in the app; what helps is built into the
// protocol). Each switch below was experimental and off; it is now on unless the lab turns it off. Each stays
// within its mode's limits where the switch is read (speculation needs TCP 加速, so 标准 only; the others act in
// every mode). Evidence and the review's verdicts: docs/research/solomon-builtin.md.
//
// The lab's kill-switch is CUVEN_LAB_OFF, '+'-separated names from builtinSwitches (no commas: final.sh's rows are
// comma-separated), read once at start. The app has no way to set it.

// Not in builtinSwitches because each is read where it acts: "udp-fec", UDP-TERM's loss repair (tcpterm.go asks NEG
// ufec with utm); "solcc", the carrier controllers' setting (SolccBuiltin). CUVEN_LAB_OFF also names mobile's built-in 实验性 rows by id (mobile.ExperimentalSet).

// LabOffEnv is the lab's kill-switch for the built-in defaults.
const LabOffEnv = "CUVEN_LAB_OFF"

// builtinSwitches are the built-in defaults by their lab name.
var builtinSwitches = map[string]*atomic.Bool{
	"browser-opening":    &browserOpening, // the browser-template opening (browser_opening.go)
	"browser-flight":     &browserFlight,  // the browser flight; the relay's half is -browser-answer
	"speculative":        &tcpTermSpeculative,
	"early-window":       &tcpTermEarlyWindow, // TCP-TERM's stream window raised with the CONNECT request (tcpterm.go)
	"stall-tcp-leg":      &stallTCPLeg,        // 封锁快速切换 (outage_recover.go)
	"fast-stall":         &fastStall,
	"term-watch":         &termWatch,
	"throttle-arm":       &throttleStreamArm, // TCP-TERM streams arm throttle rule R1's windows (throttle_fast.go)
	"throttle-fast":      &throttleFast,      // the policer-signature path to the TCP A/B (throttle_fast.go)
	"gap-hold":           &gapHoldOn,         // the first data packet after a new carrier (gap_hold.go)
	"idle-keepers":       &idleKeepers,
	"idle-sampler":       &idleSampler,       // careful resume's sampler holds no timer on an idle tunnel (careful_resume.go)
	"rc-unpadded":        &rcUnpadded,        // no envelope padding on a backlogged reliable stream (reliable.go)
	"smart-rcg":          &smartRCG,          // 智能's gated reliable carriage, NEG rcg (gated.go)
	"ordered-retransmit": &orderedRetransmit, // lost stream data resent lowest offset first (outage_recover.go, quic-go patch 48)
	"spec-shape":         &specShape,         // a speculative stream waits for the flight's second datagram (flight_slot.go)
	"lossbook":           &lossBookOn,        // the loss-tolerant senders' loss book (internal/cc/losstol lossbook.go)
	"stall-yield":        &stallYield,        // a stall yields to a network change, bounded (carriers_yield.go)
	"probe-heard":        &probeOnHeard,      // the reactive probe after an outage (outage_recover.go, quic-go patch 58)
}

// SolccBuiltin is the carrier controllers' built-in setting (docs/research/SOLOMON-CC.md, cclab n=3: bloated RPM
// 433→678, 30 % loss download 2.1→18.7 Mbit/s): the upload sender's drain-to-target and min-RTT confirmation, and
// losstol's 40 % pay-back, policer guard and fast floor. The relay's half is cuven-wg-relay -solomon-cc. It acts
// where the client's controller is BBRv1 or losstol, so never in 高安全 (NewReno, fixed).
//
// drainmax=2 (R20) bounds the drain to two gain-cycle phases past the drain phase, so the sender yields only while
// the queue can be drained: beside a queue-filling flow an unbounded drain gave up most of a shallow buffer.
// Simulated (romecc TestSolSimFairness and TestSolSimExplore, 3 seeds): beside one CUBIC flow on a 1 BDP buffer it
// takes 0.67–0.80 of the link (unbounded 0.37–0.41, shipped BBRv1 0.90–0.95), and alone its queue and RPM equal the
// unbounded drain's (635–743 RPM). Not measured in the lab.
const SolccBuiltin = "drain+drainmax=2+confirm+ltmax=40+ltpolice+ltfast"

func init() {
	off := os.Getenv(LabOffEnv)
	applyBuiltins(off)
	applyOrderedRetransmit() // the fork's process-wide switch follows the built-in
	applyLossBook()          // and losstol's, before any controller is built
	// CUVEN_R18_SOLCC, when set, still decides (the lab's arms); "solcc" in CUVEN_LAB_OFF leaves shipped BBRv1.
	if os.Getenv("CUVEN_R18_SOLCC") == "" && !BuiltinOff("solcc") {
		o := solcc.Parse(SolccBuiltin, "")
		solcc.Set(&o)
	}
}

// applyBuiltins turns every built-in on, then off the ones off names.
func applyBuiltins(off string) {
	for _, s := range builtinSwitches {
		s.Store(true)
	}
	for _, name := range strings.Split(off, "+") {
		if s := builtinSwitches[strings.TrimSpace(name)]; s != nil {
			s.Store(false)
		}
	}
}

// BuiltinOff reports whether the lab's kill-switch names a built-in (for callers that re-apply switches, such as
// mobile.ExperimentalSet's rows).
func BuiltinOff(name string) bool {
	for _, n := range strings.Split(os.Getenv(LabOffEnv), "+") {
		if strings.TrimSpace(n) == name {
			return true
		}
	}
	return false
}

// lossBookOn is the built-in "lossbook" (R21): the loss-tolerant senders this process builds for Cuven Solomon
// refund spurious losses and do not learn an outage as random loss (losstol's lossbook.go). Unit-tested only, so
// CUVEN_LAB_OFF=lossbook gives the learning before it back. The relay's half is -solomon-lossbook.
var lossBookOn atomic.Bool

// applyLossBook hands the built-in to losstol, which reads it when a controller is built.
func applyLossBook() { losstol.SetLossBook(lossBookOn.Load()) }
