package wg

import (
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fq"
)

// FQ-TUNNEL U (docs/roadmap/FQ-TUNNEL.md, 实验性): the client's inner packets wait in a per-flow fair queue
// (internal/fq: DRR, new flows first, CoDel per flow) in front of wireguard-go instead of in one FIFO behind it. The
// carrier's queue is kept shallow (fqCarrierBacklog envelopes) so the standing queue forms where flows are told
// apart. Nothing changes on the wire: WireGuard numbers packets in the order it reads them.

// fairQueue is the experimental switch, read when a tunnel opens (Config.FairQueue also turns it on).
var fairQueue atomic.Bool

// EnableFairQueue turns the upstream fair queue on or off for tunnels opened afterwards.
func EnableFairQueue(on bool) { fairQueue.Store(on) }

const (
	// fqCarrierBacklog is how many data envelopes the carrier's queue may hold before the fair queue holds back:
	// enough to keep the writer busy, few enough that a new flow's packet waits behind little.
	fqCarrierBacklog = 8
	// fqLimit is the fair queue's byte cap: the 512 full-size packets the plain ingress channel held.
	fqLimit = packetQueueSize * 1500
	// fqRecheck bounds a wait on a carrier that may have been replaced meanwhile.
	fqRecheck = 5 * time.Millisecond
)

// sendBacklog is a carrier whose writer has a data queue the fair queue can keep shallow.
type sendBacklog interface {
	backlog() (queued int, rtt time.Duration, dequeued <-chan struct{})
}

// enableFQ switches t to the fair queue, gated by m's current carrier.
func (t *memoryTUN) enableFQ(m *carrierManager) {
	t.fq = fq.New(fqLimit)
	t.gate = func() (bool, time.Duration, <-chan struct{}) {
		ac := m.current.Load()
		if ac == nil {
			return true, 0, nil
		}
		b, ok := ac.conn.(sendBacklog)
		if !ok {
			return true, 0, nil
		}
		queued, rtt, wait := b.backlog()
		return queued < fqCarrierBacklog, rtt, wait
	}
}

// readFQ is Read with the fair queue: it waits for a packet and for room in the carrier's queue, then returns up to
// len(buffers) packets, each from the flow DRR picks.
func (t *memoryTUN) readFQ(buffers [][]byte, sizes []int, offset int) (int, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-t.done:
			return 0, os.ErrClosed
		default:
		}
		room, rtt, wait := t.gate()
		t.fq.SetRTT(rtt)
		if room {
			n := 0
			for n < len(buffers) {
				packet := t.fq.Pop()
				if packet == nil {
					break
				}
				if len(buffers[n])-offset < len(packet) {
					return n, io.ErrShortBuffer
				}
				sizes[n] = copy(buffers[n][offset:], packet)
				n++
			}
			if n > 0 {
				return n, nil
			}
			select {
			case <-t.done:
				return 0, os.ErrClosed
			case <-t.fq.Wake():
			}
			continue
		}
		if timer == nil {
			timer = time.NewTimer(fqRecheck)
		} else {
			timer.Reset(fqRecheck)
		}
		select {
		case <-t.done:
			return 0, os.ErrClosed
		case <-wait:
		case <-timer.C:
		}
	}
}

func (s *https3Carrier) backlog() (int, time.Duration, <-chan struct{}) {
	return s.queue.DataQueued(), s.srtt(), s.queue.Dequeued()
}

func (c *tcpCarrier) backlog() (int, time.Duration, <-chan struct{}) {
	return c.queue.DataQueued(), 0, c.queue.Dequeued()
}
