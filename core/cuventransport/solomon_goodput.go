package cuventransport

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// solomon-goodput's relay switches for the clean cells (experimental, off by default; read from the environment at
// start, so a matrix row sets them with env:KEY=VALUE; the setters are for tests). Each composes with the lean wire
// (leanwire.go) and with Rome's switches.
//
//   - CUVEN_R18_CODEL_SHARE=x (0 < x <= 1): the HTTPS/3 session queue's CoDel target is x of the carrier's smoothed
//     RTT instead of 5 %. On a clean path the outer sender paces at the bottleneck's rate, so an inner flow's
//     standing queue forms here, and at 5 % (4 ms at 80 ms) CoDel drops inner packets with no path loss: an inner
//     QUIC download through the tunnel lost 6–10 % of its goodput to it in the emulation (internal/solomongoodput).
//     Only datagram traffic queues here: TCP-TERM streams do not.
//   - CUVEN_R18_TRMCC=rome: a TCP-TERM session's loss-tolerant downlink (-trm-cc losstol, the default) is Rome's
//     flavour (internal/cc/romecc's losstol: bbrq's PROBE_RTT at 0.75 BDP, the phase-aware floor) instead of
//     losstol.NewQUIC. BBRv1's PROBE_RTT costs nearly the whole line for 200 ms every 10 s; on a clean path that is
//     most of the distance to the per-packet ceiling. Rome's -rome-exp cc switches apply to it too.
//     CUVEN_R18_TRMCC=rome+drain+rttconfirm (or rome-lowq) is the same with Rome's cc-drain and cc-rttconfirm on for it (a Solomon relay
//     without Rome never reads -rome-exp): BBRv1's PROBE_BW drains to the target, so a bulk download's standing
//     queue falls from about 50 ms to 9 ms at 20 Mbit/s and 80 ms in the emulation, at the same goodput.

const (
	CoDelShareEnv = "CUVEN_R18_CODEL_SHARE"
	TrmCCEnv      = "CUVEN_R18_TRMCC"
)

var (
	relayCoDelShare atomic.Uint64 // the share in millionths; 0: sendq's 5 %
	trmRome         atomic.Pointer[romecc.Options]
)

func init() {
	if v, err := strconv.ParseFloat(os.Getenv(CoDelShareEnv), 64); err == nil {
		SetRelayCoDelShare(v)
	}
	if o, ok := parseTrmCC(os.Getenv(TrmCCEnv)); ok {
		trmRome.Store(o)
	}
}

// parseTrmCC parses CUVEN_R18_TRMCC: "rome", then options joined by "+" (no commas: a matrix row splits on them):
// drain (cc-drain), rttconfirm (cc-rttconfirm). "rome-lowq" is rome+drain+rttconfirm. Anything else is not a
// value of the switch.
func parseTrmCC(v string) (*romecc.Options, bool) {
	if v == "rome-lowq" {
		v = "rome+drain+rttconfirm"
	}
	parts := strings.Split(v, "+")
	if parts[0] != "rome" {
		return nil, false
	}
	o := &romecc.Options{}
	for _, p := range parts[1:] {
		switch p {
		case "drain":
			o.Drain = true
		case "rttconfirm":
			o.RTTConfirm = true
		default:
			return nil, false
		}
	}
	return o, true
}

// SetRelayCoDelShare sets the HTTPS/3 session queue's CoDel target share for sessions started afterwards; a value
// outside (0, 1] restores sendq's 5 %.
func SetRelayCoDelShare(share float64) {
	if !(share > 0 && share <= 1) {
		share = 0
	}
	relayCoDelShare.Store(uint64(share * 1e6))
}

// RelayCoDelShare reports the share (0: sendq's 5 %).
func RelayCoDelShare() float64 { return float64(relayCoDelShare.Load()) / 1e6 }

// SetTrmRomeFlavour switches a TCP-TERM session's loss-tolerant downlink to Rome's flavour (lowQueue: with cc-drain
// and cc-rttconfirm), for sessions granted afterwards.
func SetTrmRomeFlavour(on, lowQueue bool) {
	if !on {
		trmRome.Store(nil)
		return
	}
	trmRome.Store(&romecc.Options{Drain: lowQueue, RTTConfirm: lowQueue})
}

func trmRomeFlavour() bool { return trmRome.Load() != nil }

// trmRomeController makes the Rome-flavoured controller; tests replace it.
var trmRomeController = func() congestion.Controller {
	var o romecc.Options
	if p := trmRome.Load(); p != nil {
		o = *p
	}
	// cc's CUVEN_R18_SOLCC drain and confirm (internal/cc/solcc) are the same two switches: either names them.
	sc := solcc.Current()
	o.Drain, o.RTTConfirm = o.Drain || sc.Drain, o.RTTConfirm || sc.Confirm
	o.SolomonBook = true // a Solomon session: -solomon-lossbook decides, not Rome's cc-lossbook
	return romecc.NewLossTolerant(o)
}

// newH3SessionQueue is an HTTPS/3 session's envelope queue (h3EnvelopeConn.queue).
func newH3SessionQueue() *sendq.Queue {
	q := sendq.New(h3DataQueue, h3CoverQueue)
	if share := RelayCoDelShare(); share > 0 {
		q.SetTargetShare(share)
	}
	return q
}
