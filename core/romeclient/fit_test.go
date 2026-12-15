package romeclient

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// exp:fit on the client drops only a device QUIC probe above carrier Q's datagram room: never the handshake, never a
// size the flow already uses (a room that shrank sends it in a capsule), never a flow that is not QUIC, and nothing
// on carrier T.
func TestFitDropsOnlyProbes(t *testing.T) {
	exp.Set(expFit)
	t.Cleanup(func() { exp.Set("") })
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierQ, room: 1400}
	m.attach(a)
	u, err := m.open()
	if err != nil {
		t.Fatal(err)
	}
	long := func(n int) []byte { b := make([]byte, n); b[0], b[4] = 0xc3, 1; return b }
	short := func(n int) []byte { b := make([]byte, n); b[0] = 0x41; return b }
	send := func(p []byte, to string) int {
		_ = u.Send(p, to)
		caps, dgs := a.take()
		n := len(dgs)
		for _, c := range caps {
			if len(c.value) > 100 { // payload capsules; the OPEN is short
				n++
			}
		}
		return n
	}
	const quicDst, otherDst = "192.0.2.1:443", "192.0.2.2:9000"
	if send(long(1252), quicDst) != 1 || send(short(1252), quicDst) != 1 || send(short(1390), quicDst) != 1 {
		t.Fatal("dropped the handshake or a size within the room")
	}
	if send(short(1450), quicDst) != 0 || m.counters().FitDrops != 1 {
		t.Fatal("sent a probe above the room")
	}
	a.room = 1200 // the path shrank: sizes in use still go, in capsules
	if send(short(1390), quicDst) != 1 {
		t.Fatal("dropped a size the flow already uses after the room shrank")
	}
	send(short(100), otherDst) // the flow's first payload is not a QUIC long header
	if send(short(1450), otherDst) != 1 || send(short(1460), otherDst) != 1 {
		t.Fatal("dropped a payload of a flow that is not QUIC")
	}
}
