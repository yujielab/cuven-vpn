// Package exp holds Cuven Rome's switches. A switch is either built in (on by default, see builtin) or an experiment
// (R18 research prototype, off unless it is named). The relay names them with -rome-exp, the app's core with
// mobile.SetRomeExperiments, both as a comma-separated list; a name may carry a value (name=value). Unknown names
// are kept and ignored, so an old build takes a newer list.
//
// Kill-switches, for the lab only: "name=off" turns a built-in switch off, and "builtin=off" turns every built-in
// switch off (the protocol as it was before they were built in). The app never names either.
//
// The set is process-wide and read at the points where a session, a connection or a flow is set up: change it
// before the session starts.
package exp

import (
	"strings"
	"sync/atomic"
)

// Off is the value that turns a built-in switch off; AllBuiltin=Off turns them all off.
const (
	Off        = "off"
	AllBuiltin = "builtin"
)

// builtin holds the switches built into the protocol and their default values. Each one helped on paired evidence,
// hurt no other cell, adds no tell and works with old clients and old relays both ways (docs/research/
// rome-builtin.md has the verdicts). Both ends read the same table: a relay switch is named *-relay, a client switch
// is read only by romeclient, and a name both read applies to both.
var builtin = map[string]string{
	// Connect: flows follow the session request before its 200, and ride the 0-RTT flight within the replay-safe
	// subset (the CONNECT and a TLS ClientHello); the relay itself keeps a 0-RTT flight to that subset.
	"pipeline":    "",
	"early-flows": "",
	"early-gate":  "",
	// Carrier T's send queue outside congestion control (TCP_NOTSENT_LOWAT).
	"t-lowat": "",
	// Congestion control: losstol both ways (the relay's -rome-quic-cc default, the client's up-cc), its queue and
	// policer guards, and careful resume of the remembered window.
	"up-cc":         "losstol",
	"cc-rttconfirm": "",
	"cc-drain":      "",
	"cc-lt-police":  "",
	// The loss-tolerant sender's loss book (R21, internal/cc/losstol lossbook.go): a spurious loss is refunded and
	// an outage's rounds are not learned as random loss. Unit tests only, no lab row; cc-lossbook=off is the
	// learning before it.
	"cc-lossbook": "",
	"cc-resume":   "",
	// Recovery after an outage. probe-heard (R21, both ends; quic-go patch 58): the first packet heard while probe
	// timeouts run is answered with one probe at once; the timer stays quic-go's. Unit tests only, no lab row.
	"probe-heard":      "",
	"recover-keep":     "",
	"recover-fresh":    "",
	"recover-retry":    "",
	"recover-redial":   "",
	"recover-return-q": "",
	// A cold start that carrier T won goes back to Q too once QUIC is shown to work, and the race's head start
	// covers one lost Initial (romeclient, R21). Unit tests with fake dialers only; no lab row.
	"cold-return-q": "",
	// The race's losing Q connection is kept for that return instead of closed and dialed again (romeclient, R21):
	// no second QUIC handshake. Unit tests with fake dialers only; no lab row.
	"cold-keep-q": "",
	// Goodput and cost on the wire: Chromium-like ACK decimation that pauses under loss (both ends), UDP FEC
	// behind its loss gate (negotiated in ROME_SETTINGS), DATA-frame headers coalesced, fewer flow ACKs.
	"ackdec":      "",
	"ackdec-loss": "",
	"udpfec":      "",
	// udpfec's sparse real-time repair (R21; cuventransport/fec_sparse.go, both ends): on a lossy path every
	// source of a slow flow (at most 600 packets a second) is followed by one repair, at most 4 Mbit/s of them.
	// Synthetic-clock unit tests only; no lab row.
	"udpfec-sparse": "",
	// udpfec's gate follows the loss-tolerant sender's learned loss where the connection has one (R21 loss-2a,
	// both ends; cuventransport/rome_udpfec.go sampleFloor). Unit tests only; udpfec-floor=off keeps the packet
	// rule (three losses and 0.1 % of a window).
	"udpfec-floor": "",
	// Tail repair (R21, both ends; cuventransport/rome_tailrepair.go, quic-go patch 40): on a path where the
	// loss-tolerant sender has learned random loss, a flight's last packet is sent once more, within a budget of
	// min(2 × the learned loss, 20 %) of the bytes; nothing on a clean path or under a policer hold. Unit tests
	// only; no lab row.
	"tail-repair":     "",
	"coalesce":        "",
	"coalesce-relay":  "",
	"ack-every":       "256",
	"ack-every-relay": "192",
	// The relay's CPU (rome-cpu, rome-relaycost) and the client's receive window (max download).
	"readahead-relay":  "",
	"inline-relay":     "",
	"sendinline-relay": "",
	"bulkread-relay":   "",
	// The relay process's GC target (rome-cpu2): GOGC 50, process-wide; Cuven Solomon's relay cost was measured
	// with it and is unchanged (rome-builtin.md).
	"gc-relay": "50",
	"rwin":     "6144",
	// Inner packet size (rome-mtu): an inner QUIC connection's path MTU probe above the datagram room is dropped, so
	// its packets settle on one datagram each (internal/pmtufit; relay and client).
	"fit": "",
	// Flow scheduling on carrier Q, both ends (core/rome/sched): a flow's first bytes leave ahead of bulk, with a
	// credit that keeps the bulk class's share. Inside the encryption: packets, sizes and pacing are unchanged.
	// An exception to this table's criterion: built in on the owner's R20 order with in-process emulation as its
	// only evidence (rometest TestRomeSchedShortFlowAheadOfBulk); no paired lab row exists yet.
	"sched": "",
	// Flow-start copies on carrier Q, both ends (core/rome/flowcopy): a new TCP flow's first 1200 B are sent twice
	// more, 8 to 15 ms apart, only after the handshake and only while the connection declared a loss in the last
	// 30 s. Built in on the owner's R21 order; the evidence is Cuven Solomon's same mechanism in process (80 ms,
	// 10 % loss, n=200: 135 → 94 ms to the first byte), not a Rome lab row. A tell on lossy paths only.
	"flowcopy":       "",
	"flowcopy-relay": "",
}

var current atomic.Pointer[map[string]string]

// Set replaces the named switches with the comma-separated list csv ("" names none: every built-in switch on, every
// experiment off).
func Set(csv string) {
	m := make(map[string]string)
	for _, item := range strings.Split(csv, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, value, _ := strings.Cut(item, "=")
		m[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	current.Store(&m)
}

// On reports whether the switch name is on.
func On(name string) bool {
	_, ok := Value(name)
	return ok
}

// Value returns the switch's value ("" when it has none) and whether it is on: named without "=off", or built in
// and not turned off.
func Value(name string) (string, bool) {
	var named map[string]string
	if m := current.Load(); m != nil {
		named = *m
	}
	if v, ok := named[name]; ok {
		if v == Off {
			return "", false
		}
		return v, true
	}
	v, ok := builtin[name]
	if !ok || named[AllBuiltin] == Off {
		return "", false
	}
	return v, true
}

// Builtin reports whether name is built in (on by default).
func Builtin(name string) bool {
	_, ok := builtin[name]
	return ok
}

// String is the named set as Set takes it, in no particular order (built-in switches only when named).
func String() string {
	m := current.Load()
	if m == nil {
		return ""
	}
	var parts []string
	for k, v := range *m {
		if v != "" {
			k += "=" + v
		}
		parts = append(parts, k)
	}
	return strings.Join(parts, ",")
}
