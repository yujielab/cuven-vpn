package wg

import "testing"

func TestFlowStartMatch(t *testing.T) {
	syn := make([]byte, 60)
	syn[0], syn[9] = 0x45, 6
	syn[20+13] = 0x02
	if !flowStartPacket(syn) {
		t.Fatal("SYN not a flow start")
	}
	ack := append([]byte(nil), syn...)
	ack[20+13] = 0x10
	if flowStartPacket(ack) {
		t.Fatal("ACK taken for a flow start")
	}
	f := newFlowStartTracker(1280)
	f.note(syn)
	m := &carrierManager{starts: f}
	msg := make([]byte, f.wireLen(len(syn)))
	msg[0] = 4
	if !m.keepEnvelope(msg) || m.keepEnvelope(msg) {
		t.Fatal("the SYN's message should match once")
	}
}
