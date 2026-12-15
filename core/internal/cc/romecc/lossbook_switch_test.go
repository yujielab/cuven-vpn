package romecc

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// TestLossBookSwitch (R21 review G3-3): Rome's loss-tolerant sender has the loss book built in, and
// -rome-exp cc-lossbook=off builds it without. Seen from outside: on a clean path, packets reported lost and then
// spurious leave the published loss at 0 with the book and above 0 without it.
func TestLossBookSwitch(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	learned := func(set string) float64 {
		return learnedWith(t, set, func() congestion.Controller { return New("losstol") })
	}
	if !exp.Builtin("cc-lossbook") {
		t.Fatal("cc-lossbook is not built in")
	}
	on, off := learned(""), learned("cc-lossbook=off")
	t.Logf("learned loss with 6 %% spurious losses on a clean path: %.4f with the book, %.4f without", on, off)
	if on != 0 {
		t.Errorf("with the book: learned loss %.4f, want 0", on)
	}
	if off <= 0 {
		t.Errorf("cc-lossbook=off: learned loss %.4f: the book is still on", off)
	}
}

// learnedWith is the loss a controller made by make_ under the -rome-exp setting set publishes after 200 rounds on
// a clean path where 6 % of the packets are reported lost and then spurious.
func learnedWith(t *testing.T, set string, make_ func() congestion.Controller) float64 {
	t.Helper()
	exp.Set(set)
	c := make_()
	now := time.Unix(1000, 0)
	rtt := congestion.NewRTTStats()
	rtt.UpdateRTT(80*time.Millisecond, 0)
	c.Start(congestion.State{Now: now, RTT: rtt, MaxDatagramSize: 1200})
	var pn int64
	for range 200 {
		var ev congestion.AckEvent
		var late []int64
		for i := range 100 {
			c.OnPacketSent(congestion.SentPacket{Time: now, PacketNumber: pn, Bytes: 1200, PriorInFlight: i * 1200, AckEliciting: true})
			if i < 6 {
				ev.Lost = append(ev.Lost, congestion.LostPacket{PacketNumber: pn, Bytes: 1200})
				late = append(late, pn)
			} else {
				ev.Acked = append(ev.Acked, congestion.AckedPacket{PacketNumber: pn, Bytes: 1200})
			}
			pn++
		}
		now = now.Add(80 * time.Millisecond)
		ev.Time, ev.PriorInFlight = now, 100*1200
		rtt.UpdateRTT(80*time.Millisecond, 0)
		c.OnRTTUpdated()
		c.OnAckEvent(ev)
		for _, p := range late {
			c.OnSpuriousLoss(p)
		}
	}
	f, ok := c.(interface{ AmbientLoss() float64 })
	if !ok {
		t.Fatalf("%T does not report its learned loss", c)
	}
	return f.AmbientLoss()
}

// TestLossBookSwitchPerProtocol (the R21 review's G1-7 and G3-7): each protocol's opt-out reaches its own senders
// on the two lab paths where they were crossed. Rome's cc-lt-plain (Solomon's controller for a Rome session)
// follows cc-lossbook, not Solomon's switch; Solomon's CUVEN_R18_TRMCC=rome (Rome's controller for a Solomon
// session, Options.SolomonBook) follows Solomon's switch, not cc-lossbook.
func TestLossBookSwitchPerProtocol(t *testing.T) {
	t.Cleanup(func() { exp.Set(""); losstol.SetLossBook(true) })
	plain := func() congestion.Controller { return New("losstol") }
	solomon := func() congestion.Controller { return NewLossTolerant(Options{SolomonBook: true}) }
	for _, tc := range []struct {
		name        string
		set         string
		solomonBook bool
		make_       func() congestion.Controller
		book        bool
	}{
		{"Rome cc-lt-plain, both on", "cc-lt-plain", true, plain, true},
		{"Rome cc-lt-plain, Solomon's off", "cc-lt-plain", false, plain, true},
		{"Rome cc-lt-plain, cc-lossbook=off", "cc-lt-plain,cc-lossbook=off", true, plain, false},
		{"Solomon on Rome's controller, both on", "", true, solomon, true},
		{"Solomon on Rome's controller, cc-lossbook=off", "cc-lossbook=off", true, solomon, true},
		{"Solomon on Rome's controller, Solomon's off", "", false, solomon, false},
	} {
		losstol.SetLossBook(tc.solomonBook)
		got := learnedWith(t, tc.set, tc.make_)
		if tc.book && got != 0 {
			t.Errorf("%s: learned loss %.4f, want 0 (the book on)", tc.name, got)
		}
		if !tc.book && got <= 0 {
			t.Errorf("%s: learned loss %.4f, want over 0 (the book off)", tc.name, got)
		}
	}
}
