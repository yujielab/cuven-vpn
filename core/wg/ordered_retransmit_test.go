package wg

import (
	"testing"

	"github.com/quic-go/quic-go"
)

// TestOrderedRetransmitBuiltIn (R21): offset-ordered stream retransmission (quic-go patch 48) is a built-in
// default: the fork's process-wide switch is on once the built-ins are applied, CUVEN_LAB_OFF=ordered-retransmit
// leaves it off, and the Enable call still decides for a lab arm.
func TestOrderedRetransmitBuiltIn(t *testing.T) {
	was := quic.OrderedStreamRetransmission()
	t.Cleanup(func() { applyBuiltins(""); quic.SetOrderedStreamRetransmission(was); orderedRetransmit.Store(was) })
	if !was {
		t.Fatal("the fork's ordered retransmission is off after package init: the built-in was not applied")
	}
	applyBuiltins("ordered-retransmit")
	applyOrderedRetransmit()
	if quic.OrderedStreamRetransmission() {
		t.Fatal("CUVEN_LAB_OFF=ordered-retransmit left it on")
	}
	applyBuiltins("")
	applyOrderedRetransmit()
	if !quic.OrderedStreamRetransmission() {
		t.Fatal("the built-in did not turn it on")
	}
	EnableOrderedRetransmit(false)
	if quic.OrderedStreamRetransmission() || orderedRetransmit.Load() {
		t.Fatal("EnableOrderedRetransmit(false) left it on")
	}
}
