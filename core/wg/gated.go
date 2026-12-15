package wg

import "sync/atomic"

// Gated reliable carriage for 智能 (NEG rcg, cuventransport/gated_carriage.go; built in, lab kill-switch name
// "smart-rcg"). 智能 keeps its loss repair, flow-start duplicates and 自动 controller; with rcg granted each side
// also sends its data envelopes as DATAGRAM capsules on the request stream while its own direction is both lossy
// and backlogged (cuventransport.GatedMeter: loss over 1 %, off under 0.5 %; a sender that fills its window, off when
// it is application-limited), so QUIC recovers the loss of a bulk transfer and a lone real-time flow stays on
// DATAGRAMs with loss repair. The whole session switches at once.
//
// What it changes on the client: the writer's lane and, while gated, the queue's CoDel round trip
// (cuventransport.ReliableAQMScale). Nothing else: no controller is installed (carrier.trm is untouched, 自动's
// upload controller stays), the relay still carries only WireGuard ciphertext, and a relay that does not grant rcg
// changes nothing.
//
// Tell: while gated, the upload's packets are stream-packed (full-size QUIC packets) instead of one DATAGRAM per
// envelope, on a path that is lossy and loaded. Not measured in the lab; the backlog rule is argued and unit-tested
// (cuventransport TestGatedMeterAppLimitedStaysOnDatagrams), not field-proven.
var smartRCG atomic.Bool

// SmartGatedCarriage reports whether 智能 asks for gated reliable carriage (the built-in "smart-rcg").
func SmartGatedCarriage() bool { return smartRCG.Load() && !BuiltinOff("smart-rcg") }
