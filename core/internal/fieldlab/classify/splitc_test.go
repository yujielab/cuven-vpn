//go:build advlab && sim && fieldlabcw && splitc

package classify

import (
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The split pair's switches: hs's option C split envelopes (claude/r16-hs@af3ff1cd or later). Only trees that have
// them set splitc.
func init() {
	setSplitShape = func(shape string) {
		wg.SetSplitShape(map[string]cuventransport.SplitShape{"off": cuventransport.SplitOff,
			"equal": cuventransport.SplitEqual, "room": cuventransport.SplitRoom}[shape])
	}
	// The relay offers spl to every arm, as -split-envelopes does; the off arm's client never asks for it.
	offerSplit = func(c *cuventransport.RelayConfig) {
		c.Negotiation.Offer = c.Negotiation.Offer.With(cuventransport.NegSpl)
	}
	splitPieces = func(t *wg.Tunnel) uint64 {
		c := t.Counters()
		return uint64(c.SplitPiecesSent + c.SplitPiecesReceived) // the bulk is downstream: the relay splits
	}
}
