//go:build advlab

package emulate

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// PacketConn applies a Link to what an inner net.PacketConn sends, in real time: each datagram is written when
// the link says it arrives, or never. One delivery goroutine writes them in order, so the real wire sees the
// link's order. Reads pass through; put another PacketConn on the other end for the other direction. Classify
// tells the link what the observer sees of a datagram (QUIC, long header); nil treats every datagram as plain UDP.
type PacketConn struct {
	net.PacketConn
	Link     *Link
	Classify func(b []byte) (quic, long bool)

	mu      sync.Mutex
	closed  bool
	queue   []pending
	wake    chan struct{}
	started bool
	stopped chan struct{}
}

type pending struct {
	at   time.Time
	data []byte
	addr net.Addr
}

// WriteTo hands b to the link. It reports success for a dropped datagram, as a network would, and net.ErrClosed
// after Close.
func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	udp, ok := addr.(*net.UDPAddr)
	local, _ := c.LocalAddr().(*net.UDPAddr)
	p := Packet{Size: len(b), Flow: Flow{Proto: UDP}}
	if ok {
		p.Flow.Server = udp.AddrPort()
	}
	if local != nil {
		p.Flow.Client = local.AddrPort()
	}
	if c.Classify != nil {
		p.QUIC, p.QUICLong = c.Classify(b)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	// The clock is read under the lock, so the link sees times that never decrease.
	at, reason := c.Link.Process(time.Now(), p)
	if reason != Delivered {
		return len(b), nil
	}
	if !c.started {
		c.started, c.wake, c.stopped = true, make(chan struct{}, 1), make(chan struct{})
		go c.deliver()
	}
	c.queue = append(c.queue, pending{at: at, data: append([]byte(nil), b...), addr: addr})
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return len(b), nil
}

// deliver writes queued datagrams in order, each at its arrival time.
func (c *PacketConn) deliver() {
	defer close(c.stopped)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		if len(c.queue) == 0 {
			c.mu.Unlock()
			<-c.wake
			continue
		}
		next := c.queue[0]
		if wait := time.Until(next.at); wait > 0 {
			c.mu.Unlock()
			timer.Reset(wait)
			select {
			case <-timer.C:
			case <-c.wake:
				if !timer.Stop() {
					<-timer.C
				}
			}
			continue
		}
		c.queue = c.queue[1:]
		c.mu.Unlock()
		_, _ = c.PacketConn.WriteTo(next.data, next.addr)
	}
}

// Close closes the inner connection; datagrams still on the link are dropped.
func (c *PacketConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.queue = nil
	started := c.started
	c.mu.Unlock()
	if started {
		select {
		case c.wake <- struct{}{}:
		default:
		}
		<-c.stopped
	}
	return c.PacketConn.Close()
}

// QUICClassifier recognises QUIC by its fixed bit and long headers by the form bit, as a middlebox does.
func QUICClassifier(b []byte) (quic, long bool) {
	if len(b) == 0 || b[0]&0x40 == 0 {
		return false, false
	}
	return true, b[0]&0x80 != 0
}

// Apply replays a trace through an up and a down link and returns what an observer behind them sees: the
// delivered records at their arrival times, renormalised to start at zero, and the two links' counters. Flows of
// the trace become distinct flows (client port 1000+flow, server port 443) so per-flow policers see them.
func Apply(t *trace.Trace, up, down Config, seed uint64) (*trace.Trace, Stats, Stats) {
	base := time.Unix(0, 0)
	// One epoch for both directions, so their blackouts coincide.
	up.Epoch, down.Epoch = base, base
	upLink, downLink := NewLink(up, seed), NewLink(down, seed+1)
	out := &trace.Trace{Meta: t.Meta}
	// The generator's seed stays in Meta.Seed; the emulator's goes in the notes.
	out.Meta.Notes = strings.TrimSpace(fmt.Sprintf("%s emulate-seed=%d", t.Meta.Notes, seed))
	client := netip.MustParseAddr("192.0.2.1")
	server := netip.MustParseAddr("198.51.100.1")
	for _, r := range t.Records {
		link := upLink
		if r.Dir == trace.Down {
			link = downLink
		}
		p := Packet{Size: r.Size, Flow: Flow{Proto: UDP,
			Client: netip.AddrPortFrom(client, 1000+r.Flow), Server: netip.AddrPortFrom(server, 443)},
			QUIC: r.Class == trace.ClassQUICLong || r.Class == trace.ClassQUICShort, QUICLong: r.Class == trace.ClassQUICLong}
		if r.Class == trace.ClassTCP || r.Class == trace.ClassTLSRecord || r.Class == trace.ClassTCPControl {
			p.Flow.Proto = TCP
		}
		at, reason := link.Process(base.Add(r.T), p)
		if reason != Delivered {
			continue
		}
		delivered := r
		delivered.T = at.Sub(base)
		out.Records = append(out.Records, delivered)
	}
	out.Records = trace.Normalize(out.Records)
	return out, upLink.Stats(), downLink.Stats()
}
