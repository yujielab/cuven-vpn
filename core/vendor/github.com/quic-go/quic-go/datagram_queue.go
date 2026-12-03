package quic

import (
	"context"
	"sync"

	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/utils/ringbuffer"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

const (
	// Cuven: 32 queued DATAGRAM frames hid a standing queue behind the
	// tunnel's own CoDel queue: when the congestion window limits the rate,
	// 32 full-size frames are over a second at 0.3 Mbit/s. With a short queue
	// the backlog waits where CoDel sees and trims it. Add blocks as before.
	maxDatagramSendQueueLen = 8
	// Cuven: 128 dropped 0.3-0.8 % of a tunnel's datagrams whenever a burst
	// arrived faster than the reader was scheduled (BENCH7). The queue only
	// fills while the reader lags, so the larger bound costs memory only then.
	maxDatagramRcvQueueLen = 1024
)

type datagramQueue struct {
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	// Cuven: patch 15. Bypass datagrams wait in their own FIFO, so a
	// non-bypass datagram blocked by the congestion window never holds
	// back user data, and the reverse.
	bypassQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent        chan struct{} // used to notify Add that a datagram was dequeued
	bypassSent  chan struct{} // Cuven: patch 15, the same for the bypass queue

	rcvMx    sync.Mutex
	rcvQueue [][]byte
	rcvd     chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger  utils.Logger
	qlogger qlogwriter.Recorder
}

func newDatagramQueue(hasData func(), logger utils.Logger, qlogger qlogwriter.Recorder) *datagramQueue {
	return &datagramQueue{
		hasData: hasData,
		rcvd:    make(chan struct{}, 1),
		sent:    make(chan struct{}, 1),
		// Cuven: patch 15
		bypassSent: make(chan struct{}, 1),
		closed:     make(chan struct{}),
		logger:     logger,
		qlogger:    qlogger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	h.sendMx.Lock()

	for {
		// don't queue frames after the connection is closed
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return h.closeErr
		default:
		}

		queue, sent := &h.sendQueue, h.sent
		if f.Bypass { // Cuven: patch 15
			queue, sent = &h.bypassQueue, h.bypassSent
		}
		if queue.Len() < maxDatagramSendQueueLen {
			queue.PushBack(f)
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-sent: // drain any stale notification, so we don't wake up immediately below
		default:
		}
		h.sendMx.Unlock()
		// The queue is full. Wait until a frame is dequeued.
		select {
		case <-h.closed:
			return h.closeErr
		case <-sent:
		}
		h.sendMx.Lock()
	}
}

// Peek gets the next non-bypass DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

// Cuven: patch 15. PeekAny returns the head of the non-bypass queue, or
// else of the bypass queue, and which it is; PopFrom pops that queue.
func (h *datagramQueue) PeekAny() (f *wire.DatagramFrame, bypass bool) {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if !h.sendQueue.Empty() {
		return h.sendQueue.PeekFront(), false
	}
	if !h.bypassQueue.Empty() {
		return h.bypassQueue.PeekFront(), true
	}
	return nil, false
}

// PeekBypass returns the head of the bypass queue.
func (h *datagramQueue) PeekBypass() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.bypassQueue.Empty() {
		return nil
	}
	return h.bypassQueue.PeekFront()
}

// PopFrom pops the head of the bypass queue or of the other one.
func (h *datagramQueue) PopFrom(bypass bool) {
	if !bypass {
		h.Pop()
		return
	}
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.bypassQueue.PopFront()
	select {
	case h.bypassSent <- struct{}{}:
	default:
	}
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	data := make([]byte, len(f.Data))
	copy(data, f.Data)
	var queued bool
	h.rcvMx.Lock()
	if len(h.rcvQueue) < maxDatagramRcvQueueLen {
		h.rcvQueue = append(h.rcvQueue, data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()

	if !queued {
		if h.logger.Debug() {
			h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
		}
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.DatagramDropped{
				Direction: qlog.DirectionReceiving,
				Raw:       qlog.RawInfo{Length: len(f.Data), PayloadLength: qlog.OmitLength},
				Trigger:   "buffer_full",
			})
		}
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	for {
		h.rcvMx.Lock()
		if len(h.rcvQueue) > 0 {
			data := h.rcvQueue[0]
			h.rcvQueue = h.rcvQueue[1:]
			h.rcvMx.Unlock()
			return data, nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeErr = e
	close(h.closed)
}
