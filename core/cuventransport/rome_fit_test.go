package cuventransport

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/internal/pmtufit"
)

// fitPort counts what a FECSession sends.
type fitPort struct {
	romeNullPort
	sent *atomic.Int64
}

func (p fitPort) SendFEC(Kind, []byte) error { p.sent.Add(1); return nil }

// exp:fit on the relay drops only an inner QUIC probe above the datagram room: never the handshake, never a size the
// flow already uses (a room that shrank sends it in a capsule), never a payload of a flow that is not QUIC, and
// never while udpfec sends.
func TestRomeFitDropsOnlyProbes(t *testing.T) {
	var datagrams, capsules int
	room := 1400
	c := &romeControl{
		datagram: func(b []byte) error {
			if len(b) > room {
				return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(room)}
			}
			datagrams++
			return nil
		},
		write: func(b []byte) error { capsules++; return nil },
		room:  func() int { return room },
	}
	quicLong := func(n int) []byte { b := make([]byte, n); b[0], b[4] = 0xc3, 1; return b }
	quicShort := func(n int) []byte { b := make([]byte, n); b[0] = 0x41; return b }
	fit := new(pmtufit.Fit)
	sent := func(p []byte) bool {
		d, k := datagrams, capsules
		if err := c.sendUDP(7, p, fit); err != nil {
			t.Fatal(err)
		}
		return datagrams+capsules > d+k
	}
	if !sent(quicLong(1252)) || !sent(quicShort(1252)) || !sent(quicShort(1390)) {
		t.Fatal("dropped the handshake or a size within the room")
	}
	if sent(quicShort(1450)) {
		t.Fatal("sent a probe above the room")
	}
	room = 1200 // the path shrank: the sizes in use still go, in capsules
	k := capsules
	if !sent(quicShort(1390)) || !sent(quicShort(1252)) || capsules != k+2 {
		t.Fatal("dropped a size the flow already uses after the room shrank")
	}

	other := new(pmtufit.Fit)
	d := datagrams + capsules
	for _, n := range []int{100, 1450, 1460} {
		p := quicShort(n) // a flow that did not start with a QUIC long header
		if err := c.sendUDP(8, p, other); err != nil {
			t.Fatal(err)
		}
	}
	if datagrams+capsules != d+3 {
		t.Fatal("dropped a payload of a flow that is not QUIC")
	}

	// udpfec sending (its gate nil: always on): every payload goes through the FECSession, none dropped.
	var fecSent atomic.Int64
	c.fec = NewRomeFECSession(fitPort{sent: &fecSent}, nil, nil)
	defer c.fec.Close()
	c.fecRoom = func() int { return room }
	c.fecSend.Store(true)
	probes := new(pmtufit.Fit)
	_ = c.sendUDP(9, quicLong(1200), probes)
	_ = c.sendUDP(9, quicShort(1450), probes)
	deadline := time.Now().Add(2 * time.Second)
	for fecSent.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fecSent.Load() < 2 {
		t.Fatalf("udpfec on: %d of 2 payloads sent", fecSent.Load())
	}
}
