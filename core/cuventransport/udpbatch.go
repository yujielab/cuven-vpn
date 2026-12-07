package cuventransport

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Relay socket batching (DESIGN19 §2.2 COST, relay side): the relay's UDP sockets read and write many datagrams per
// system call (recvmmsg and sendmmsg through golang.org/x/net's batch API), send runs of equal-size datagrams to
// one destination as one UDP GSO super-datagram (UDP_SEGMENT) and receive coalesced datagrams with UDP GRO, where
// the kernel supports them. Nothing waits to fill a batch: a read returns what the socket holds, and every write a
// loop queued is flushed before the loop blocks again. Without kernel support, or on other systems, each socket
// falls back to one datagram per call. The wire bytes are the same either way.
//
// The switches are process-wide (cmd/cuven-wg-relay -udp-batch, -udp-gso, -udp-gro) and are set before serving.
// Defaults: all on.

// SocketBatchConfig selects the relay's socket batching.
type SocketBatchConfig struct {
	// Batch reads and writes several datagrams per system call (recvmmsg, sendmmsg). Off, every socket reads and
	// writes one datagram per call, as before.
	Batch bool
	// GSO sends runs of equal-size datagrams to one destination as one UDP_SEGMENT write (Linux 4.18+). It needs
	// Batch. A socket whose first GSO write fails with EIO or EINVAL (no checksum offload on the route) turns it
	// off for itself and resends without it.
	GSO bool
	// GRO receives coalesced datagrams on the client-facing raw UDP listener (UDP_GRO, Linux 5.0+). It needs Batch.
	GRO bool
	// Size is the number of datagrams per batch on the listener; per-session sockets use a quarter of it (at
	// least 4). Zero selects 32.
	Size int
}

// RelaySocketBatch is the relay's socket batching; cmd/cuven-wg-relay sets it before it starts serving.
var RelaySocketBatch = SocketBatchConfig{Batch: true, GSO: true, GRO: true}

func (c SocketBatchConfig) size(session bool) int {
	n := c.Size
	if n <= 0 {
		n = 32
	}
	n = min(n, 256)
	if session {
		n = max(4, n/4)
	}
	return n
}

// gsoMaxBytes bounds one GSO super-datagram's payload (the kernel's limit is 65507 for IPv4 less headers) and
// gsoMaxSegments its segment count (UDP_MAX_SEGMENTS is 64 on older kernels).
const (
	gsoMaxBytes    = 64000
	gsoMaxSegments = 64
	groBufferSize  = 65535
	batchCmsgSpace = 64
)

// batchPacketConn is the part of ipv4.PacketConn and ipv6.PacketConn the relay uses.
type batchPacketConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

// batchConn is one UDP socket with batching state. A nil *batchConn means one datagram per call.
type batchConn struct {
	conn *net.UDPConn
	pc   batchPacketConn
	gso  atomic.Bool
	gro  bool
}

// newBatchConn returns conn's batching state under RelaySocketBatch, or nil when batching is off or unsupported.
// gro asks for UDP GRO on the socket.
func newBatchConn(conn *net.UDPConn, gro bool) *batchConn {
	cfg := RelaySocketBatch
	if conn == nil || !cfg.Batch || !batchSupported {
		return nil
	}
	b := &batchConn{conn: conn}
	if local, ok := conn.LocalAddr().(*net.UDPAddr); ok && local.IP.To4() == nil {
		b.pc = ipv6PC{ipv6.NewPacketConn(conn)}
	} else {
		b.pc = ipv4.NewPacketConn(conn)
	}
	if cfg.GSO && socketSupportsGSO(conn) {
		b.gso.Store(true)
	}
	if gro && cfg.GRO {
		b.gro = enableGRO(conn)
	}
	return b
}

type ipv6PC struct{ *ipv6.PacketConn }

func (p ipv6PC) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return p.PacketConn.ReadBatch(ms, flags)
}

func (p ipv6PC) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	return p.PacketConn.WriteBatch(ms, flags)
}

// batchReader reads datagrams one at a time from a socket that it fills a batch at a time. The returned payload
// stays valid until the next call that has to read the socket again (pending reports false before it).
type batchReader struct {
	conn  *net.UDPConn
	b     *batchConn
	msgs  []ipv4.Message
	bufs  [][]byte
	n, i  int
	off   int // into msgs[i] when it carries GRO segments
	seg   int // GRO segment size of msgs[i]; 0 for a plain datagram
	addr  netip.AddrPort
	plain []byte // the fallback's buffer
}

// newBatchReader reads conn with b (nil: one datagram per call) into buffers of bufSize bytes, batch of them.
func newBatchReader(conn *net.UDPConn, b *batchConn, bufSize, batch int) *batchReader {
	r := &batchReader{conn: conn, b: b}
	if b == nil {
		r.plain = make([]byte, bufSize)
		return r
	}
	if b.gro {
		bufSize = max(bufSize, groBufferSize)
	}
	r.msgs = make([]ipv4.Message, batch)
	r.bufs = make([][]byte, batch)
	for i := range r.msgs {
		r.bufs[i] = make([]byte, bufSize)
		r.msgs[i].Buffers = [][]byte{r.bufs[i]}
		if b.gro {
			r.msgs[i].OOB = make([]byte, batchCmsgSpace)
		}
	}
	return r
}

// pending reports whether next returns without reading the socket.
func (r *batchReader) pending() bool {
	if r.b == nil {
		return false
	}
	if r.seg > 0 && r.off < r.msgs[r.i].N {
		return true
	}
	return r.i+1 < r.n
}

// next returns the next datagram and its source (unmapped).
func (r *batchReader) next() ([]byte, netip.AddrPort, error) {
	if r.b == nil {
		n, from, err := r.conn.ReadFromUDPAddrPort(r.plain)
		if err != nil {
			return nil, netip.AddrPort{}, err
		}
		return r.plain[:n], netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), nil
	}
	if r.seg > 0 && r.off < r.msgs[r.i].N {
		return r.segment(), r.addr, nil
	}
	r.i++
	for r.i >= r.n {
		n, err := r.b.pc.ReadBatch(r.msgs, 0)
		if err != nil {
			r.n, r.i = 0, 0
			return nil, netip.AddrPort{}, err
		}
		r.n, r.i = n, 0
	}
	m := &r.msgs[r.i]
	r.addr = netip.AddrPort{}
	if ua, ok := m.Addr.(*net.UDPAddr); ok {
		ap := ua.AddrPort()
		r.addr = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	r.seg, r.off = 0, 0
	if r.b.gro && m.NN > 0 {
		if size := groSegmentSize(m.OOB[:m.NN]); size > 0 && size < m.N {
			r.seg = size
			return r.segment(), r.addr, nil
		}
	}
	return r.bufs[r.i][:m.N], r.addr, nil
}

func (r *batchReader) segment() []byte {
	end := min(r.off+r.seg, r.msgs[r.i].N)
	p := r.bufs[r.i][r.off:end]
	r.off = end
	return p
}

// batchWriter queues datagrams to one destination (nil for a connected socket) and writes them a batch at a time.
// Queued datagrams are copied. It is used by one goroutine.
type batchWriter struct {
	conn  *net.UDPConn
	b     *batchConn
	to    *net.UDPAddr
	toAP  netip.AddrPort
	arena []byte
	sizes []int
	msgs  []ipv4.Message
	segs  []int
	offs  []int
	oobs  [][]byte
	max   int
}

// newBatchWriter writes to to (invalid: conn is connected) through b (nil: each datagram at once).
func newBatchWriter(conn *net.UDPConn, b *batchConn, to netip.AddrPort, batch int) *batchWriter {
	w := &batchWriter{conn: conn, b: b, toAP: to, max: batch}
	if to.IsValid() {
		w.to = net.UDPAddrFromAddrPort(to)
	}
	if b != nil {
		w.arena = make([]byte, 0, batch*MaxDatagramSize)
		w.sizes = make([]int, 0, batch)
		w.msgs = make([]ipv4.Message, 0, batch)
	}
	return w
}

// queued reports whether a flush has work.
func (w *batchWriter) queued() bool { return len(w.sizes) > 0 }

// write queues p, or sends it at once without batching. The error is the fallback's write error or a flush's.
func (w *batchWriter) write(p []byte) error {
	if w.b == nil {
		var err error
		if w.to != nil {
			_, err = w.conn.WriteToUDPAddrPort(p, w.toAP)
		} else {
			_, err = w.conn.Write(p)
		}
		return err
	}
	if len(p) > MaxDatagramSize || len(p) == 0 {
		return nil
	}
	if len(w.sizes) == w.max || len(w.arena)+len(p) > cap(w.arena) {
		if err := w.flush(); err != nil {
			return err
		}
	}
	w.arena = append(w.arena, p...)
	w.sizes = append(w.sizes, len(p))
	return nil
}

// flush writes every queued datagram. Datagrams the socket refuses are dropped, as UDP drops them; flush returns
// the first such error, and stops at once on a closed socket.
func (w *batchWriter) flush() error {
	if w.b == nil || len(w.sizes) == 0 {
		return nil
	}
	defer func() {
		w.arena, w.sizes = w.arena[:0], w.sizes[:0]
	}()
	w.build(w.b.gso.Load())
	var first error
	for k := 0; k < len(w.msgs); {
		n, err := w.b.pc.WriteBatch(w.msgs[k:], 0)
		if err == nil {
			k += max(n, 1)
			continue
		}
		k += max(n, 0)
		if k >= len(w.msgs) {
			break
		}
		if w.segs[k] > 0 && gsoFailed(err) {
			// No segmentation offload on this route: send the rest one datagram per message from now on.
			w.b.gso.Store(false)
			w.unsegment(k)
			continue
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if first == nil {
			first = err
		}
		k++
	}
	return first
}

// build lays the queued datagrams out as messages: with gso, a run of equal sizes (the last may be shorter) to one
// destination becomes one UDP_SEGMENT message. segs holds each message's segment size, 0 for a plain datagram.
func (w *batchWriter) build(gso bool) {
	w.msgs, w.segs, w.offs = w.msgs[:0], w.segs[:0], w.offs[:0]
	used, off := 0, 0
	for i := 0; i < len(w.sizes); {
		size := w.sizes[i]
		j, total := i+1, size
		if gso {
			for j < len(w.sizes) && j-i < gsoMaxSegments && total+w.sizes[j] <= gsoMaxBytes && w.sizes[j] <= size {
				total += w.sizes[j]
				j++
				if w.sizes[j-1] < size {
					break
				}
			}
		}
		m := ipv4.Message{Buffers: [][]byte{w.arena[off : off+total]}}
		if w.to != nil {
			m.Addr = w.to
		}
		seg := 0
		if j-i > 1 {
			if used == len(w.oobs) {
				w.oobs = append(w.oobs, make([]byte, batchCmsgSpace))
			}
			m.OOB = putGSOSize(w.oobs[used], size)
			used++
			seg = size
		}
		w.msgs = append(w.msgs, m)
		w.segs = append(w.segs, seg)
		w.offs = append(w.offs, off)
		off += total
		i = j
	}
}

// unsegment rewrites the messages from k on as plain datagrams.
func (w *batchWriter) unsegment(k int) {
	start := w.offs[k]
	end := len(w.arena)
	tail := w.msgs[:k]
	segs := w.segs[:k]
	offs := w.offs[:k]
	for off := start; off < end; {
		// Recover the datagram boundaries from sizes: find the queued datagram starting at off.
		size := w.sizeAt(off)
		m := ipv4.Message{Buffers: [][]byte{w.arena[off : off+size]}}
		if w.to != nil {
			m.Addr = w.to
		}
		tail = append(tail, m)
		segs = append(segs, 0)
		offs = append(offs, off)
		off += size
	}
	w.msgs, w.segs, w.offs = tail, segs, offs
}

// sizeAt returns the size of the queued datagram that starts at arena offset off.
func (w *batchWriter) sizeAt(off int) int {
	pos := 0
	for _, size := range w.sizes {
		if pos == off {
			return size
		}
		pos += size
	}
	return len(w.arena) - off
}

// errGSOUnsupported marks a socket without GSO.
var errGSOUnsupported = errors.New("udp gso unsupported")

// hubUpstreamWriter is an HTTPS session's writer to its upstream: batched when the upstream is a UDP socket and
// RelaySocketBatch allows, else one Write per datagram (chain mode, the Sim's in-memory upstream).
type hubUpstreamWriter struct {
	plain io.Writer
	w     *batchWriter
	b     *batchConn
}

func newHubUpstreamWriter(upstream io.ReadWriteCloser) *hubUpstreamWriter {
	if conn, ok := upstream.(*net.UDPConn); ok {
		if b := newBatchConn(conn, false); b != nil {
			return &hubUpstreamWriter{w: newBatchWriter(conn, b, netip.AddrPort{}, RelaySocketBatch.size(true)), b: b}
		}
	}
	return &hubUpstreamWriter{plain: upstream}
}

func (h *hubUpstreamWriter) queued() bool { return h.w != nil && h.w.queued() }

func (h *hubUpstreamWriter) write(p []byte) error {
	if h.w == nil {
		_, err := h.plain.Write(p)
		return err
	}
	return h.w.write(p)
}

func (h *hubUpstreamWriter) flush() error {
	if h.w == nil {
		return nil
	}
	return h.w.flush()
}

// hubUpstreamReader returns a function that reads one datagram from upstream, a batch at a time when the session's
// writer batches. The datagram stays valid until the next call.
func hubUpstreamReader(upstream io.ReadWriteCloser, w *hubUpstreamWriter) func() ([]byte, error) {
	if conn, ok := upstream.(*net.UDPConn); ok && w.b != nil {
		r := newBatchReader(conn, w.b, MaxPayloadSize+1, RelaySocketBatch.size(true))
		return func() ([]byte, error) {
			p, _, err := r.next()
			return p, err
		}
	}
	var buf [MaxPayloadSize + 1]byte
	return func() ([]byte, error) {
		n, err := upstream.Read(buf[:])
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
}
