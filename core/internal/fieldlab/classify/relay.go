//go:build advlab

package classify

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Relay is the field lab's capture point for UDP protocols (DESIGN18 §2.2): a loopback relay between one client and
// a backend that delays every datagram by Delay each way, in order (one queue per direction, as a link does), the
// same emulated path for every protocol and for the browser baseline. It records each datagram's direction, size and
// QUIC header class when it reaches the relay: the vantage point is mid-path (an up packet to the next down packet
// reads as one delay, not two). Nothing else is kept: no addresses, no payloads (trace's capture policy).
type Relay struct {
	conn    *net.UDPConn
	backend *net.UDPAddr
	delay   time.Duration
	toBack  chan queued

	// mtu, when set (SetPathMTU), is the path MTU in IPv4 packet bytes: a datagram whose packet (payload + 28) is
	// bigger is dropped without ICMP, in either direction, and counted in oversize; it is not recorded (it never
	// crosses the path).
	mtu      atomic.Int64
	oversize atomic.Int64

	mu      sync.Mutex
	client  *net.UDPAddr            // the client of the current recording; datagrams from any other source are not relayed
	retired map[netip.AddrPort]bool // clients of earlier recordings
	start   time.Time
	records []trace.Record
	up      *net.UDPConn
}

type queued struct {
	data []byte
	due  time.Time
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
	r := &Relay{conn: c, backend: b, delay: delay, toBack: make(chan queued, 8192)}
	if err := r.dialBackend(); err != nil {
		_ = c.Close()
		return nil, err
	}
	go r.fromClient()
	go r.sendToBackend()
	return r, nil
}

// dialBackend opens a new socket to the backend and relays what comes back on it; mu is not held.
func (r *Relay) dialBackend() error {
	up, err := net.DialUDP("udp", nil, r.backend)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.up = up
	r.mu.Unlock()
	toClient := make(chan queued, 8192)
	go r.fromBackend(up, toClient)
	go r.sendToClient(up, toClient)
	return nil
}

// SetPathMTU makes the relay a path of mtu bytes (IPv4 packets) that drops bigger datagrams silently, as a PMTU black
// hole does; 0 removes the limit.
func (r *Relay) SetPathMTU(mtu int) { r.mtu.Store(int64(mtu)) }

// Oversize counts the datagrams the path MTU dropped.
func (r *Relay) Oversize() int64 { return r.oversize.Load() }

// fits reports whether a datagram of n payload bytes crosses the path, counting it when it does not.
func (r *Relay) fits(n int) bool {
	if mtu := r.mtu.Load(); mtu > 0 && int64(n)+28 > mtu {
		r.oversize.Add(1)
		return false
	}
	return true
}

// Addr is the address the client dials.
func (r *Relay) Addr() string { return r.conn.LocalAddr().String() }

// recordLocked adds one datagram; mu is held.
func (r *Relay) recordLocked(dir trace.Dir, b []byte) {
	now := time.Now()
	if r.start.IsZero() {
		r.start = now
	}
	class := trace.ClassUDP
	if len(b) > 0 && b[0]&0x40 != 0 {
		class = trace.ClassQUICShort
		if b[0]&0x80 != 0 {
			class = trace.ClassQUICLong
		}
	}
	r.records = append(r.records, trace.Record{T: now.Sub(r.start), Dir: dir, Size: min(len(b), trace.MaxSize), Class: class})
}

// transient reports a read error the relay survives (an ICMP-induced refusal while a peer reopens its socket).
func transient(err error) bool { return !errors.Is(err, net.ErrClosed) }

func (r *Relay) fromClient() {
	buf := make([]byte, 65536)
	for {
		n, from, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			if transient(err) {
				continue
			}
			close(r.toBack)
			return
		}
		r.mu.Lock()
		if r.client == nil && !r.retired[from.AddrPort()] {
			r.client = from
		}
		if r.client == nil || r.client.AddrPort() != from.AddrPort() {
			r.mu.Unlock()
			continue // a straggler from a connection before Reset
		}
		if !r.fits(n) {
			r.mu.Unlock()
			continue
		}
		r.recordLocked(trace.Up, buf[:n])
		r.mu.Unlock()
		r.toBack <- queued{data: append([]byte(nil), buf[:n]...), due: time.Now().Add(r.delay)}
	}
}

func (r *Relay) sendToBackend() {
	for q := range r.toBack {
		time.Sleep(time.Until(q.due))
		r.mu.Lock()
		up := r.up
		r.mu.Unlock()
		_, _ = up.Write(q.data)
	}
}

func (r *Relay) fromBackend(up *net.UDPConn, toClient chan<- queued) {
	defer close(toClient)
	buf := make([]byte, 65536)
	for {
		n, err := up.Read(buf)
		if err != nil {
			if transient(err) {
				continue
			}
			return
		}
		if !r.fits(n) {
			continue
		}
		r.mu.Lock()
		current := r.up == up
		if current {
			r.recordLocked(trace.Down, buf[:n])
		}
		r.mu.Unlock()
		if current {
			toClient <- queued{data: append([]byte(nil), buf[:n]...), due: time.Now().Add(r.delay)}
		}
	}
}

func (r *Relay) sendToClient(up *net.UDPConn, toClient <-chan queued) {
	for q := range toClient {
		time.Sleep(time.Until(q.due))
		r.mu.Lock()
		to, current := r.client, r.up == up
		r.mu.Unlock()
		if to != nil && current {
			_, _ = r.conn.WriteToUDP(q.data, to)
		}
	}
}

// Trace returns what the relay recorded with meta.
func (r *Relay) Trace(meta trace.Meta) *trace.Trace {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &trace.Trace{Meta: meta, Records: trace.Normalize(append([]trace.Record(nil), r.records...))}
}

// Reset starts a new recording for a new connection (after a warm-up): what was recorded is dropped, the backend is
// reached on a new socket, and the next client source becomes the only one relayed, so a straggler of the warm-up in
// either direction can neither enter the trace nor start its clock.
func (r *Relay) Reset() error {
	r.mu.Lock()
	old := r.up
	if r.client != nil {
		if r.retired == nil {
			r.retired = map[netip.AddrPort]bool{}
		}
		r.retired[r.client.AddrPort()] = true
	}
	r.records, r.start, r.client = nil, time.Time{}, nil
	r.mu.Unlock()
	if err := r.dialBackend(); err != nil {
		return err
	}
	_ = old.Close()
	return nil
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
	r.mu.Lock()
	up := r.up
	r.mu.Unlock()
	_ = up.Close()
}

// recorder is what both relays offer a capture.
type recorder interface {
	Addr() string
	Trace(trace.Meta) *trace.Trace
	Reset() error
	Since(time.Time) time.Duration
	Close()
}

var (
	_ recorder = (*Relay)(nil)
	_ recorder = (*TCPRelay)(nil)
)
