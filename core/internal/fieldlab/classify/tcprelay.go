//go:build advlab

package classify

import (
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/capture"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// TCPRelay is Relay for TCP protocols: a loopback proxy for one client at a time that delays every chunk by Delay
// each way, in order, and records the TLS records each side sends when they reach the proxy (advlab/capture's record
// splitter; a stream that is not TLS is recorded by read). Only directions, sizes and times are kept.
type TCPRelay struct {
	ln      net.Listener
	backend string
	delay   time.Duration
	rec     atomic.Pointer[recording]
}

// recording is one recording: its connections and the time of its first read.
type recording struct {
	rec   *capture.Recorder
	start atomic.Pointer[time.Time]
}

// NewTCPRelay listens on loopback and forwards each connection to backend with delay each way.
func NewTCPRelay(backend string, delay time.Duration) (*TCPRelay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &TCPRelay{ln: ln, backend: backend, delay: delay}
	r.rec.Store(&recording{rec: capture.NewRecorder()})
	go r.serve()
	return r, nil
}

// Addr is the address the client dials.
func (r *TCPRelay) Addr() string { return r.ln.Addr().String() }

func (r *TCPRelay) serve() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		b, err := net.Dial("tcp", r.backend)
		if err != nil {
			_ = c.Close()
			continue
		}
		// Each side is read through a recording wrapper (its reads are what that side sent, timed on arrival) and
		// written raw.
		rec := r.rec.Load()
		fromClient := &capture.Conn{Conn: c, Rec: rec.rec, Dir: trace.Down}
		fromServer := &capture.Conn{Conn: b, Rec: rec.rec, Dir: trace.Up}
		go r.pipe(rec, fromClient, b)
		go r.pipe(rec, fromServer, c)
	}
}

// pipe copies src to dst, each chunk delay after it was read, in order.
func (r *TCPRelay) pipe(rec *recording, src io.Reader, dst net.Conn) {
	type chunk struct {
		data []byte
		due  time.Time
	}
	queue := make(chan chunk, 4096)
	go func() {
		defer dst.Close()
		for c := range queue {
			time.Sleep(time.Until(c.due))
			if _, err := dst.Write(c.data); err != nil {
				for range queue {
				}
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			now := time.Now()
			rec.start.CompareAndSwap(nil, &now)
			queue <- chunk{data: append([]byte(nil), buf[:n]...), due: time.Now().Add(r.delay)}
		}
		if err != nil {
			close(queue)
			return
		}
	}
}

// Trace returns what the relay recorded with meta.
func (r *TCPRelay) Trace(meta trace.Meta) *trace.Trace { return r.rec.Load().rec.Trace(meta) }

// Reset starts a new recording for the connections accepted from now on (after a warm-up connection).
func (r *TCPRelay) Reset() error {
	r.rec.Store(&recording{rec: capture.NewRecorder()})
	return nil
}

// Since returns how long after the current recording's first read t is (about the trace's clock).
func (r *TCPRelay) Since(t time.Time) time.Duration {
	if s := r.rec.Load().start.Load(); s != nil {
		return t.Sub(*s)
	}
	return 0
}

// Close stops accepting.
func (r *TCPRelay) Close() { _ = r.ln.Close() }
