//go:build advlab

package classify

import (
	"net"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Relay is the field lab's capture point for UDP protocols (DESIGN18 §2.2): a loopback relay between one client and
// a backend that delays every datagram by Delay each way, the same emulated path for every protocol and for the
// browser baseline, and records each datagram's direction, size and arrival time at the relay. Nothing else is kept:
// no addresses, no payloads (trace's capture policy).
type Relay struct {
	conn    *net.UDPConn
	backend *net.UDPAddr
	delay   time.Duration

	mu      sync.Mutex
	client  *net.UDPAddr
	start   time.Time
	records []trace.Record
	up      *net.UDPConn
}

// NewRelay listens on loopback for one client and forwards to backend with delay each way.
func NewRelay(backend string, delay time.Duration) (*Relay, error) {
	b, err := net.ResolveUDPAddr("udp", backend)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	up, err := net.DialUDP("udp", nil, b)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	r := &Relay{conn: c, backend: b, delay: delay, up: up}
	go r.fromClient()
	go r.fromBackend()
	return r, nil
}

// Addr is the address the client dials.
func (r *Relay) Addr() string { return r.conn.LocalAddr().String() }

func (r *Relay) record(dir trace.Dir, n int, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.start.IsZero() {
		r.start = now
	}
	class := trace.ClassUDP
	if n > 0 && b[0]&0x40 != 0 {
		class = trace.ClassQUICShort
		if b[0]&0x80 != 0 {
			class = trace.ClassQUICLong
		}
	}
	r.records = append(r.records, trace.Record{T: now.Sub(r.start), Dir: dir, Size: min(n, trace.MaxSize), Class: class})
}

func (r *Relay) fromClient() {
	buf := make([]byte, 65536)
	for {
		n, from, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.mu.Lock()
		r.client = from
		r.mu.Unlock()
		r.record(trace.Up, n, buf[:n])
		pkt := append([]byte(nil), buf[:n]...)
		time.AfterFunc(r.delay, func() { _, _ = r.up.Write(pkt) })
	}
}

func (r *Relay) fromBackend() {
	buf := make([]byte, 65536)
	for {
		n, err := r.up.Read(buf)
		if err != nil {
			return
		}
		r.record(trace.Down, n, buf[:n])
		pkt := append([]byte(nil), buf[:n]...)
		time.AfterFunc(r.delay, func() {
			r.mu.Lock()
			to := r.client
			r.mu.Unlock()
			if to != nil {
				_, _ = r.conn.WriteToUDP(pkt, to)
			}
		})
	}
}

// Trace returns what the relay recorded with meta.
func (r *Relay) Trace(meta trace.Meta) *trace.Trace {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &trace.Trace{Meta: meta, Records: trace.Normalize(append([]trace.Record(nil), r.records...))}
}

// Reset forgets what was recorded and restarts the clock at the next datagram, keeping the client and the backend:
// a warm-up connection is not part of the trace.
func (r *Relay) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records, r.start = nil, time.Time{}
}

// Since returns how long after the relay's first record t is, on the trace's clock.
func (r *Relay) Since(t time.Time) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return t.Sub(r.start)
}

// Close stops the relay.
func (r *Relay) Close() {
	_ = r.conn.Close()
	_ = r.up.Close()
}
