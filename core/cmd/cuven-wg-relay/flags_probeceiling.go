package main

import (
	"flag"
	"fmt"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -quic-probe-ceiling=ms (断网快速恢复, Solomon reconnect track; off by default): an authorized Cuven Solomon
// session's QUIC connection probes a silent client every ms (50 to 5000) instead of quic-go's doubling interval, for
// at most 15 s, and answers the first packet heard after an outage with a probe at once (quic-go patch 37,
// cuventransport.HTTPS3Options.ProbeCeiling). The client's side is the app's outage-recover experiment (core/wg
// SetQUICProbeCeiling). Other connections keep quic-go's backoff. It offers no NEG position: each side's probe timer
// is its own.

// relayProbeCeiling is the parsed -quic-probe-ceiling, which run reads for HTTPS3Options.ProbeCeiling.
var relayProbeCeiling time.Duration

func init() {
	registerRelayExtension(relayExtension{
		name: "quic-probe-ceiling",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			ms := fs.Int("quic-probe-ceiling", 0,
				"with -https3: probe a silent Solomon client every this many ms (50-5000; 0 off) after an outage (quic-go patch 37)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				if *ms != 0 && (*ms < 50 || *ms > 5000) {
					return fmt.Errorf("-quic-probe-ceiling: %d ms is outside 50-5000 (0 is off)", *ms)
				}
				relayProbeCeiling = time.Duration(*ms) * time.Millisecond
				return nil
			}
		},
	})
}

// -cover-pause-silent (Solomon reconnect track; off by default): a Solomon session's downstream cover pauses while the
// client is silent (cuventransport.HTTPS3Options.CoverPauseSilent), so an outage does not fill the congestion window
// with cover that blocks the first answers after the path's return.
var relayCoverPauseSilent bool

func init() {
	registerRelayExtension(relayExtension{
		name: "cover-pause-silent",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("cover-pause-silent", true, // built in: reconnect after a 10 s outage 1602 → 82 ms (n=5)
				"with -https3: pause a Solomon session's downstream cover while the client is silent (an outage)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				relayCoverPauseSilent = *on
				return nil
			}
		},
	})
}

// -quic-probe-split (P7, quic-go patch 46; off by default): every connection of the HTTPS/3 listener sends one PTO
// probe per timeout and doubles every second one (cuventransport.HTTPS3Options.ProbeSplit). During an outage it never
// sends more probe packets than quic-go's two per doubling timeout, so a censor who blackholes a flow counts the same,
// while the gaps of quic-go's series are probed and the first packet heard is answered at once. -quic-probe-ceiling,
// if set, wins for the sessions it arms.
var relayProbeSplit bool

func init() {
	registerRelayExtension(relayExtension{
		name: "quic-probe-split",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("quic-probe-split", false,
				"with -https3: one QUIC probe per timeout, doubling every second one, never more than quic-go's pairs (quic-go patch 46)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				relayProbeSplit = *on
				return nil
			}
		},
	})
}

// -quic-probe-heard (R20, quic-go patch 58; built in, on by default): an authorized Cuven Solomon session's QUIC
// connection answers the first packet heard from a client that had gone silent with one probe at once
// (cuventransport.HTTPS3Options.ProbeOnHeard). The probe timer and its backoff stay quic-go's, so a client that is
// silent (a flow blackholed both ways) is probed exactly as without the flag. An observer who drops only relay →
// client while the client keeps sending does see the difference: one probe at once per PTO interval. The
// client's half is built in too (core/wg probeOnHeard), and adds one probe on an OS path event.
var relayProbeHeard bool

func init() {
	registerRelayExtension(relayExtension{
		name: "quic-probe-heard",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("quic-probe-heard", true,
				"with -https3: answer the first packet heard from a silent Solomon client with one QUIC probe at once; the probe timer is unchanged (quic-go patch 58)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				relayProbeHeard = *on
				return nil
			}
		},
	})
}
