package wg

import "sync/atomic"

// Gated reliable carriage for 智能 (NEG rcg, cuventransport/gated_carriage.go; built in, lab kill-switch name
// "smart-rcg"). 智能 keeps its loss repair, flow-start duplicates and 自动 controller; with rcg granted each side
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

// SmartGatedCarriage reports whether 智能 asks for gated reliable carriage (the built-in "smart-rcg").
func SmartGatedCarriage() bool { return smartRCG.Load() && !BuiltinOff("smart-rcg") }
