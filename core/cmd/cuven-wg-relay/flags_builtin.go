package main

import (
	"flag"
	"os"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// Solomon's built-in carrier controllers, the relay's half (docs/research/SOLOMON-CC.md; the client's half is
// wg.SolccBuiltin):
//   - -solomon-cc (default solomonCCBuiltin): the downlink senders' solcc setting, drain-to-target bounded to two
//     phases (drainmax=2: it yields only while the queue can be drained), min-RTT
//     confirmation and losstol's 40 % pay-back, policer guard and fast floor. "off" keeps shipped BBRv1 and losstol.
//     CUVEN_R18_SOLCC, when set, still decides (the lab's arms).
//   - -down-losstol (default on): a TCP-TERM session's bb1 grant gets the trm downlink's loss-tolerant controller
//     (the fix to shipped 标准: 30 % loss download 2.1 → 16.5 Mbit/s alone). CUVEN_R18_DOWN_LOSSTOL=1 also turns it
//     on.
// Neither offers a NEG position: they change only how this relay sends to sessions whose controllers the client
// asked for, so an older client is served as it asks.

// solomonCCBuiltin is wg.SolccBuiltin (TestSolomonCCBuiltinMatchesClient).
const solomonCCBuiltin = "drain+drainmax=2+confirm+ltmax=40+ltpolice+ltfast"

func init() {
	registerRelayExtension(relayExtension{
		name: "solomon-cc",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			v := fs.String("solomon-cc", solomonCCBuiltin, "Solomon's downlink controller setting (drain, drainmax=K, confirm, "+
				"ltmax=N, ltpolice, ltfast, qcap[=N], '+'-separated), or off for shipped BBRv1 and losstol")
			down := fs.Bool("down-losstol", true, "give a TCP-TERM session's bb1 grant the loss-tolerant downlink "+
				"controller (-trm-cc losstol) instead of plain BBRv1")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				applySolomonCC(*v, os.Getenv("CUVEN_R18_SOLCC"))
				if *down {
					cuventransport.DownLossTolForBB1.Store(true)
				}
				return nil
			}
		},
	})
}

// applySolomonCC sets solcc from the flag unless the environment names a setting.
func applySolomonCC(flagValue, env string) {
	if env != "" {
		return
	}
	if flagValue == "off" || flagValue == "" {
		solcc.Set(&solcc.Options{})
		return
	}
	o := solcc.Parse(flagValue, "")
	solcc.Set(&o)
}
