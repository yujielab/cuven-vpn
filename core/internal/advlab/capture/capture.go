//go:build advlab

// Package capture writes Adversary Lab traces (package trace) from Cuven's own code in tests and from lab packet
// captures, under DESIGN14 P0's capture policy: relative times only, addresses become roles (client, server, flow
// number), names and payloads are never kept, and a capture is reduced to a trace before anything is written.
package capture

import (
	"net"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Recorder collects the records of one or more recording connections. It is safe for concurrent use.
type Recorder struct {
	mu      sync.Mutex
	start   time.Time
	records []trace.Record
	now     func() time.Time
}

// NewRecorder returns an empty recorder on the real clock.
func NewRecorder() *Recorder { return &Recorder{now: time.Now} }

func (r *Recorder) add(dir trace.Dir, size int, class trace.Class, flow uint16) {
	if size <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.start.IsZero() {
		r.start = now
	}
	r.records = append(r.records, trace.Record{T: now.Sub(r.start), Dir: dir, Size: min(size, trace.MaxSize),
		Class: class, Flow: flow})
}

// Trace returns what was recorded as a trace with meta (its Source should be trace.SourceInProcess).
func (r *Recorder) Trace(meta trace.Meta) *trace.Trace {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &trace.Trace{Meta: meta, Records: trace.Normalize(r.records)}
}

// PacketConn records every datagram written (dir) and read (-dir) on the inner connection, classified as QUIC
// short or long header when the fixed bit is set, else UDP. The size recorded is the UDP payload.
type PacketConn struct {
	net.PacketConn
	Rec  *Recorder
	Dir  trace.Dir // the direction of writes: Up on the client side
	Flow uint16
}

func classifyDatagram(b []byte) trace.Class {
	switch {
	case len(b) == 0 || b[0]&0x40 == 0:
		return trace.ClassUDP
	case b[0]&0x80 != 0:
		return trace.ClassQUICLong
	}
	return trace.ClassQUICShort
}

func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	if err == nil {
		c.Rec.add(c.Dir, n, classifyDatagram(b), c.Flow)
	}
	return n, err
}

func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.Rec.add(-c.Dir, n, classifyDatagram(b[:n]), c.Flow)
	}
	return n, addr, err
}

// Conn records a TCP stream as the TLS records an observer sees: each direction's bytes are cut at TLS record
// boundaries (5-byte header with the record length), and every record is one ClassTLSRecord record of its full
// size, stamped when its header passes (a stream cut short still records the full size of its last record).
// Bytes that do not parse as TLS records are recorded per call as ClassTCP.
type Conn struct {
	net.Conn
	Rec     *Recorder
	Dir     trace.Dir
	Flow    uint16
	mu      sync.Mutex
	out, in tlsSplitter
}

func (c *Conn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	c.out.feed(b[:n], func(size int, class trace.Class) { c.Rec.add(c.Dir, size, class, c.Flow) })
	c.mu.Unlock()
	return n, err
}

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.in.feed(b[:n], func(size int, class trace.Class) { c.Rec.add(-c.Dir, size, class, c.Flow) })
	c.mu.Unlock()
	return n, err
}

// tlsSplitter tracks TLS record boundaries in one direction of a stream.
type tlsSplitter struct {
	header [5]byte
	have   int // header bytes collected
	remain int // body bytes left of the current record
	broken bool
}

func (s *tlsSplitter) feed(b []byte, emit func(int, trace.Class)) {
	if s.broken {
		emit(len(b), trace.ClassTCP)
		return
	}
	for len(b) > 0 {
		if s.remain > 0 {
			k := min(s.remain, len(b))
			s.remain -= k
			b = b[k:]
			continue
		}
		k := copy(s.header[s.have:], b)
		s.have += k
		b = b[k:]
		if s.have < len(s.header) {
			return
		}
		typ, length := s.header[0], int(s.header[3])<<8|int(s.header[4])
		// 2^14 + 2048 is the largest record any TLS version allows (TLS 1.2 CBC).
		if typ < 20 || typ > 24 || s.header[1] != 3 || length > 1<<14+2048 {
			s.broken = true
			emit(len(b)+len(s.header), trace.ClassTCP)
			return
		}
		emit(len(s.header)+length, trace.ClassTLSRecord)
		s.have, s.remain = 0, length
	}
}
