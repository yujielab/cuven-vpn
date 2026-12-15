package cuventransport

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// Rome's udpfec gate reads the connection's loss-tolerant sender (R21 loss-2a, rome_udpfec.go sampleFloor). quic-go
// does not hand a connection's controller back, so whoever installs a Rome sender notes it here: the relay for its
// downlink (rome_cc.go) and the client for its uplink (core/romeclient upcc.go). An entry goes when its connection
// ends. A sender that is not loss-tolerant (turbo, plain BBRv1) is noted too, so the gate knows to use its packet
// rule; a connection never noted (the listener's own default sender) reads the same way.
//
// quic-go replaces a controller that breaks an invariant by NewReno for the rest of the connection
// (ConnectionStats.CCFallbacks) and tells nobody. The noted sender then has no more rounds and its last floor would
// stand for ever, so the note keeps the connection's fallback count: once it has grown, the noted sender is gone,
// RomeSenderFloor says so and tail repair is turned off.
var romeSenders sync.Map // *quic.Conn → *romeSender

type romeSender struct {
	ctrl      congestion.Controller
	fallbacks uint64      // the connection's CCFallbacks when ctrl was noted
	gone      atomic.Bool // seen replaced
}

// RomeNoteSender records ctrl as conn's installed sender. Nil conn: nothing.
func RomeNoteSender(conn *quic.Conn, ctrl congestion.Controller) {
	if conn == nil {
		return
	}
	note := &romeSender{ctrl: ctrl, fallbacks: conn.ConnectionStats().CCFallbacks}
	if _, loaded := romeSenders.Swap(conn, note); !loaded {
		context.AfterFunc(conn.Context(), func() { romeSenders.Delete(conn) })
	}
	romeTailArm(conn, ctrl) // rome_tailrepair.go
}

// RomeSenderFloor is conn's loss-tolerant sender's floor; ok is false when the sender noted for conn is not
// loss-tolerant, or none was noted.
func RomeSenderFloor(conn *quic.Conn) (s losstol.FloorSample, ok bool) {
	if conn == nil {
		return s, false
	}
	v, found := romeSenders.Load(conn)
	if !found {
		return s, false
	}
	note := v.(*romeSender)
	if note.replaced(conn.ConnectionStats().CCFallbacks) {
		if note.gone.CompareAndSwap(false, true) {
			conn.SetTailDuplication(0, 0) // its last rate was the gone sender's
		}
		return s, false
	}
	return senderFloor(note.ctrl)
}

// replaced reports whether the connection has fallen back to NewReno since the sender was noted.
func (n *romeSender) replaced(fallbacks uint64) bool { return n.gone.Load() || fallbacks > n.fallbacks }

// senderFloor is a controller's floor: a losstol sender's own, or a wrapper's (qcap) that forwards its inner one.
func senderFloor(ctrl any) (s losstol.FloorSample, ok bool) {
	switch f := ctrl.(type) {
	case losstol.FloorSource:
		return f.RawFloor(), true
	case interface {
		RawFloor() (losstol.FloorSample, bool)
	}:
		return f.RawFloor()
	}
	return s, false
}
