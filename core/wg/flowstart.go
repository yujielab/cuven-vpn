package wg

import "sync/atomic"

// DESIGN19 REL-4 part 1: flow-start packets are exempt from the client send queue's drop law (CoDel) and overflow
// drop. A lost SYN, DNS query or QUIC Initial costs its flow a retransmission timeout of about a second, where a lost
// mid-flow segment costs a fast retransmit, so under a standing queue or a throttled carrier the first page waits on
// exactly these packets (flowStartPacket, shared with LOSSY-E's duplicator). One mechanism carries it: the flow
// tagger (flow_sched.go) matches each envelope to its inner packet and the send queue takes its sendq.Tag; Start
// exempts it, on every carrier and whether or not Config.FlowFairQueue is on. sendq.PrioLimit bounds what the
// exemption can add to a full queue.

// flowStartKeep is the switch (default on; the final measurement sets it).
var flowStartKeep atomic.Bool

func init() { flowStartKeep.Store(true) }

// SetFlowStartProtection sets REL-4 part 1's switch: flow-start packets bypass the send queue's drops.
func SetFlowStartProtection(on bool) { flowStartKeep.Store(on) }

// flowStartTracker is the flow tagger under REL-4 part 1's name.
type flowStartTracker = flowTagger

func newFlowStartTracker(mtu int) *flowStartTracker { return newFlowTagger(mtu) }

// note is noteInner.
func (g *flowTagger) note(packet []byte) { g.noteInner(packet) }

// wireLen is the WireGuard transport message length of an n-byte inner packet (wireguard-go pads the plaintext to a
// multiple of 16 within the MTU, then adds the 16-byte header and the 16-byte tag).
func (g *flowTagger) wireLen(n int) int {
	padded := (n + 15) &^ 15
	if g.mtu > 0 && padded > g.mtu {
		padded = g.mtu
	}
	return padded + wgTransportExtra
}

// keepEnvelope reports whether a WireGuard message is exempt from the send queue's drops, consuming its tag (the
// bind's path uses the tags directly, through sendWireGuardTagged).
func (m *carrierManager) keepEnvelope(payload []byte) bool {
	return m.starts.tags([][]byte{payload})[0].Start
}
