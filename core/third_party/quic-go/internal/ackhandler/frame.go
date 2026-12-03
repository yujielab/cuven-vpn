package ackhandler

import (
	"github.com/quic-go/quic-go/internal/wire"
)

// FrameHandler handles the acknowledgement and the loss of a frame.
type FrameHandler interface {
	OnAcked(wire.Frame)
	OnLost(wire.Frame)
}

// Cuven: BypassFrameHandler marks the frame of a patch-15 bypass packet: the
// packet counts in bytes in flight but not against the congestion window
// that admits other packets.
type BypassFrameHandler interface {
	FrameHandler
	CuvenBypass()
}

type Frame struct {
	Frame   wire.Frame // nil if the frame has already been acknowledged in another packet
	Handler FrameHandler
}

type StreamFrame struct {
	Frame   *wire.StreamFrame
	Handler FrameHandler
}
