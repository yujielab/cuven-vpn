package wg

import (
	"os"
	"sync/atomic"
)

// Gated reliable carriage for 智能 (NEG rcg, cuventransport/gated_carriage.go). HELD: off by default, not a
// built-in; the lab turns it on with CUVEN_R18_SMART_RCG=1 (SmartRCGEnv), tests with EnableSmartGatedCarriage. It is
// held because its gain is unshown: an inner TCP the loss has already cut below the path's rate does not fill the
// connection, so the gate reads it as application-limited and leaves it on DATAGRAMs; the gate acts only for
// transfers that fill the connection despite the loss. It goes on only after an n≥10 lab cell shows a gain.
// 智能 keeps its loss repair, flow-start duplicates and 自动 controller; with rcg granted each side
// sends its data envelopes as DATAGRAM capsules on the request stream while its own direction is both lossy and
// backlogged (internal/gatemeter: loss over 1 %, off under 0.5 %; a send queue that has not emptied for about
// 1.75 s, i.e. the connection is the limit), and as DATAGRAMs otherwise and at the start. The whole session switches
// at once, and while it is on the stream no repair and no flow-start copy is made.
//
// What it changes on the client: the writer's lane, and the pause of repairs and copies while on the stream.
// Nothing else: no controller is installed (carrier.trm is untouched, 自动's upload controller stays), the send
// queue's CoDel is not rescaled, the relay still carries only WireGuard ciphertext, and a relay that does not grant
// rcg changes nothing.
//
// Tell: while on the stream, the upload's packets are stream-packed (full-size QUIC packets) instead of one DATAGRAM
// per envelope, on a path that is lossy and loaded. Not measured in the lab. The gate is unit-tested and simulated
// with the real senders (romecc TestGateSimAppLimitedAndBulk); what it does not catch is in gated_carriage.go.
var smartRCG atomic.Bool

// SmartRCGEnv is the lab's opt-in for 智能's gated reliable carriage ("1"), read once at start.
const SmartRCGEnv = "CUVEN_R18_SMART_RCG"

func init() { smartRCG.Store(os.Getenv(SmartRCGEnv) == "1") }

// EnableSmartGatedCarriage turns 智能's ask for rcg on or off for tunnels started afterwards (tests and lab tools).
func EnableSmartGatedCarriage(on bool) { smartRCG.Store(on) }

// SmartGatedCarriage reports whether 智能 asks for gated reliable carriage (off unless opted in).
func SmartGatedCarriage() bool { return smartRCG.Load() }
