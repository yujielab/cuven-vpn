package wg

import (
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Split envelopes (DESIGN19 throughput option C; kind Split, NEG spl; the envelope is wire's, the reassembler and
// sender cuventransport/split_session.go): on an HTTPS/3 carrier whose relay granted spl (and not fec), a Data
// envelope too large for the current QUIC DATAGRAM room is sent as two Split envelopes, one DATAGRAM each, instead
// of a DATAGRAM capsule on the reliable request stream, so a loss stays a plain loss (no head-of-line delay, no flow
// control). Piece 0 fills the room, piece 1 holds the remainder; both are padded by policy.

// splitSealed (hot path, on by default; SetSplitSealed) sends Split pieces through H1's sealed datagram path when
// the carrier has it. Nothing changes on the wire.
var splitSealed atomic.Bool

func init() { splitSealed.Store(true) }

// SetSplitSealed sets splitSealed (a lab switch: the app never sets it).
func SetSplitSealed(on bool) { splitSealed.Store(on) }

// splitFraming is the framing in a Split pair's wire bytes: two envelopes of ac's codec, each with a Split header.
func splitFraming(ac *activeCarrier) int {
	return cuventransport.SplitCount * (ac.codec.Overhead() + cuventransport.SplitHeader)
}

// SetSplitShape sets how split envelopes are shaped for carriers connected from now on, process-wide
// (cuventransport.SetSplitShape): SplitRoom by default, SplitOff to never ask for spl (the capsule path),
// SplitEqual for equal halves. A lab switch for decide's classifier arms; the app never sets it.
func SetSplitShape(s cuventransport.SplitShape) { cuventransport.SetSplitShape(s) }

// newCarrierSplit gives ac its Split sender and reassembler, together, when its carrier is HTTPS/3 and the relay
// granted spl, beside fec too: the relay grants spl beside fec (cuventransport.FECWithSplit, the push's default) and
// then splits downstream Data messages too large for the room, so a client without a reassembler dropped every one
// (R3's final audit: 0 of 60 full-size downloads). Split takes only what does not fit the room and fec the rest
// (sendSplit before sendFEC), as at the relay. Both live and die with this carrier session, so the sender's ids are
// sequential for the reassembler at the other end (R3).
func newCarrierSplit(ac *activeCarrier) {
	if _, h3 := ac.conn.(*https3Carrier); !h3 || cuventransport.CurrentSplitShape() == cuventransport.SplitOff {
		return
	}
	if !ac.conn.relayFeatures().Granted(cuventransport.NegSpl) {
		return
	}
	ac.splitOut, ac.splitIn = new(cuventransport.SplitSender), cuventransport.NewSplitReassembler()
}

// sendSplit sends payload as two Split envelopes on ac when it is a Data message too large for room and ac splits.
// sent reports whether it did (else the caller seals one Data envelope as before); n is the bytes written.
func (m *carrierManager) sendSplit(ac *activeCarrier, kind cuventransport.Kind, payload []byte, room int) (n int, sent bool, err error) {
	if ac.splitOut == nil || kind != cuventransport.Data || len(payload)+ac.codec.Overhead() <= room {
		return 0, false, nil
	}
	var srtt time.Duration
	if c, ok := ac.conn.(*https3Carrier); ok && c.srtt != nil {
		srtt = c.srtt()
	}
	if !ac.splitGate.Split(room, time.Now(), srtt) { // SplitAdaptive: a lasting low room takes the capsule path
		return 0, false, nil
	}
	// H1 for Split (hot path, splitSealed): sealed with the carrier's framing room and handed over without a copy,
	// under the window as before (never the datagram bypass).
	headroom := -1
	sw, sealed := ac.conn.(sealedWriter)
	if sealed && splitSealed.Load() {
		headroom = sw.sealHeadroom()
	}
	first, second, ok, err := cuventransport.SealSplitPairHeadroom(ac.codec, cuventransport.ClientToServer, ac.splitOut,
		payload, room, max(headroom, 0))
	if err != nil || !ok {
		return 0, false, err
	}
	for _, piece := range [2][]byte{first, second} {
		if headroom >= 0 {
			err = sw.writeSealed(piece, headroom, false, sendq.Tag{})
		} else {
			err = ac.conn.writePacket(piece)
		}
		if err != nil {
			return 0, true, err
		}
		m.splitSent.Add(1)
	}
	return len(first) + len(second) - 2*max(headroom, 0), true, nil
}

// openSplit takes one Split payload received on ac. When it completes a message it writes the message to dst and
// returns its length with true.
func (m *carrierManager) openSplit(ac *activeCarrier, payload, dst []byte) (int, bool) {
	if ac.splitIn == nil {
		return 0, false
	}
	id, index, piece, err := cuventransport.ParseSplit(payload)
	if err != nil {
		return 0, false
	}
	m.splitReceived.Add(1)
	var srtt time.Duration
	if c, ok := ac.conn.(*https3Carrier); ok && c.srtt != nil {
		srtt = c.srtt()
	}
	before := ac.splitIn.Incomplete()
	var joined [cuventransport.SplitMaxMessage]byte
	message, ok := ac.splitIn.Add(id, int(index), cuventransport.SplitCount, piece, time.Now(), srtt, joined[:0])
	m.splitIncomplete.Add(int64(ac.splitIn.Incomplete() - before))
	if !ok {
		return 0, false
	}
	if len(message) > len(dst) {
		// Never with wireguard-go's buffers (larger than SplitMaxMessage); a message the caller cannot take is
		// counted as lost like an incomplete one, not dropped silently (R3).
		m.splitIncomplete.Add(1)
		return 0, false
	}
	return copy(dst, message), true
}
