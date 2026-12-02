//go:build advlab

package emulate

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// PacketConn applies a Link to what an inner net.PacketConn sends, in real time: each datagram is written when
// the link says it arrives, or never. Reads pass through; put another PacketConn on the other end for the other
// direction. Classify tells the link what the observer sees of a datagram (QUIC, long header); nil treats every
// datagram as plain UDP.
type PacketConn struct {
	net.PacketConn
	Link     *Link
	Classify func(b []byte) (quic, long bool)
	mu       sync.Mutex
	closed   bool
}

// WriteTo hands b to the link. It reports success for a dropped datagram, as a network would.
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
	now := time.Now()
	at, reason := c.Link.Process(now, p)
	if reason != Delivered {
		return len(b), nil
	}
	data := append([]byte(nil), b...)
	time.AfterFunc(at.Sub(now), func() {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if !closed {
			_, _ = c.PacketConn.WriteTo(data, addr)
		}
	})
	return len(b), nil
}

// Close closes the inner connection; datagrams still on the link are dropped.
func (c *PacketConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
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
	upLink, downLink := NewLink(up, seed), NewLink(down, seed+1)
	base := time.Unix(0, 0)
	out := &trace.Trace{Meta: t.Meta}
	out.Meta.Seed = seed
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
