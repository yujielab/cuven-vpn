package cuventransport

import (
	"context"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

// Rome's udpfec gate reads the connection's loss-tolerant sender (R21 loss-2a, rome_udpfec.go sampleFloor). quic-go
// does not hand a connection's controller back, so whoever installs a Rome sender notes it here: the relay for its
// downlink (rome_cc.go) and the client for its uplink (core/romeclient upcc.go). An entry goes when its connection
// ends. A sender that is not loss-tolerant (turbo, plain BBRv1) is noted too, so the gate knows to use its packet
// rule; a connection never noted (the listener's own default sender) reads the same way.
var romeSenders sync.Map // *quic.Conn → congestion.Controller

// RomeNoteSender records ctrl as conn's installed sender. Nil conn: nothing.
func RomeNoteSender(conn *quic.Conn, ctrl congestion.Controller) {
	if conn == nil {
		return
	}
	if _, loaded := romeSenders.Swap(conn, ctrl); !loaded {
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
	return senderFloor(v)
}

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
