package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// TestAckDecimationLossPause (Cuven: patch 52): decimation pauses after a 256-packet window with at least 1 % of the
// peer's packet numbers missing, and comes back after a window with fewer; without the pause it never stops.
func TestAckDecimationLossPause(t *testing.T) {
	for _, pause := range []bool{false, true} {
		h := newAppDataReceivedPacketTracker(utils.DefaultLogger)
		h.decimateRTT = func() time.Duration { return 80 * time.Millisecond }
		h.lossPause = pause
		now := monotime.Now()
		pn := protocol.PacketNumber(0)
		recv := func(n, skipEvery int) {
			for i := range n {
				if skipEvery > 0 && i%skipEvery == skipEvery-1 {
					pn++ // a gap: this packet number never arrives
				}
				now = now.Add(time.Millisecond)
				if err := h.ReceivedPacket(pn, protocol.ECNNon, now, true); err != nil {
					t.Fatal(err)
				}
				h.GetAckFrame(now, true)
				pn++
			}
		}
		recv(256, 0)
		if !h.decimating() {
			t.Fatalf("pause %v: not decimating after a clean window", pause)
		}
		recv(256, 20) // about 5 % missing
		if h.decimating() == pause {
			t.Fatalf("pause %v: decimating %v after a window with 5 %% missing", pause, h.decimating())
		}
		recv(256, 200) // 1 missing in 256: under 1 %
		if !h.decimating() {
			t.Fatalf("pause %v: not decimating after a window under 1 %% missing", pause)
		}
		// While paused the receiver acknowledges every 2 packets.
		recv(256, 20)
		acks := 0
		for range 100 {
			now = now.Add(time.Millisecond)
			if err := h.ReceivedPacket(pn, protocol.ECNNon, now, true); err != nil {
				t.Fatal(err)
			}
			pn++
			if h.GetAckFrame(now, true) != nil {
				acks++
			}
		}
		if want := map[bool]int{false: 10, true: 50}[pause]; acks < want-1 || acks > want+1 {
			t.Fatalf("pause %v: %d ACKs for 100 packets after a lossy window, want about %d", pause, acks, want)
		}
	}
}
