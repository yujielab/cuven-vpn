package cuventransport

import (
	"io"
	"sync"
	"syscall"

	"github.com/quic-go/quic-go/http3"
)

// inline-relay (rome-relaycost; needs readahead-relay): a carrier Q flow's upload is written to the destination on
// the QUIC connection's goroutine as its packets are handled (quic-go patch 51, http3.Stream.SetDataHook), with a
// write that never waits; the flow's uplink goroutine is woken only when that cannot be done (the destination's
// socket is full, the flow's writes are busy, a frame header has not wholly arrived, the stream's end). At a paced
// 20 Mbit/s the relay's CPU is mostly goroutine wakeups (the reader's, the connection's, the uplink's, each often
// waking an idle thread), not bytes: this takes one of them off each received packet. The bytes, their order and
// what is counted for ROME_FLOW_ACK are unchanged.
const romeInlineExp = "inline-relay"

// sendinline-relay (rome-relaycost): the listener's connections write a batch of packets on the connection's
// goroutine when nothing earlier is queued or being written (quic-go patch 51, Config.InlineSend), instead of
// waking the send queue's goroutine for it: one wakeup fewer per batch sent, an upload's acknowledgements or a
// download's data. Packets leave in the same order. The QUIC listener is shared, so, like ackdec, it applies to
// every connection on it, Solomon's included.
const romeSendInlineExp = "sendinline-relay"

// romeInline is one attachment's uplink taken inline. mu serializes everything that reads the stream (the hook and
// the uplink goroutine) and guards the fields below.
type romeInline struct {
	f   *romeTCPFlow
	st  *romeFlowStream
	str *http3.Stream
	raw syscall.RawConn
	bp  *[]byte

	mu      sync.Mutex
	pending []byte // taken off the stream and counted, not yet written: the uplink goroutine writes it
	err     error  // the stream's error that the hook took
	werr    error  // the destination's write error that the hook got
	stale   bool   // the hook found st's bytes no longer count
	done    bool   // the uplink goroutine returned
}

// romeStartInline starts st's uplink inline when the switch is on and the stream and destination allow it.
func romeStartInline(f *romeTCPFlow, st *romeFlowStream, str *http3.Stream) bool {
	raw := romeRawConn(f.dest)
	if raw == nil {
		return false
	}
	in := &romeInline{f: f, st: st, str: str, raw: raw, bp: romeBuffers.Get().(*[]byte)}
	if !str.SetDataHook(in.hook) {
		romeBuffers.Put(in.bp)
		return false
	}
	go in.run()
	return true
}

// hook runs on the connection's goroutine when a frame arrives: it writes what has arrived to the destination
// without waiting, and returns false to wake the uplink goroutine for anything else.
func (in *romeInline) hook() bool {
	if !in.mu.TryLock() {
		return false
	}
	defer in.mu.Unlock()
	f := in.f
	if in.done || in.stale || in.err != nil || in.werr != nil || len(in.pending) > 0 || !f.umu.TryLock() {
		return false
	}
	defer f.umu.Unlock()
	buf := *in.bp
	wrote := false
	for {
		n, err := in.str.TryRead(buf)
		if n > 0 {
			ok, due := f.upCount(in.st, n)
			if !ok {
				in.stale = true
				return false
			}
			w, werr := romeTryWrite(in.raw, buf[:n])
			if due {
				f.sess.requestAck()
			}
			if werr != nil {
				in.werr = werr
				return false
			}
			if w < n {
				in.pending = append(in.pending[:0], buf[w:n]...)
				return false
			}
			wrote = true
		}
		if err != nil {
			in.err = err
			return false
		}
		if n == 0 {
			return wrote && !in.str.Buffered()
		}
	}
}

// run is the uplink goroutine: what the hook could not do, and the stream's end.
func (in *romeInline) run() {
	f, st := in.f, in.st
	buf := *in.bp
	defer func() {
		in.mu.Lock()
		in.done = true
		in.mu.Unlock()
		in.str.SetDataHook(nil)
		romeBuffers.Put(in.bp)
	}()
	for {
		in.mu.Lock()
		if len(in.pending) > 0 {
			f.umu.Lock()
			_, werr := f.dest.Write(in.pending)
			f.umu.Unlock()
			in.pending = in.pending[:0]
			if werr != nil {
				in.werr = werr
			}
		}
		if in.werr != nil {
			in.mu.Unlock()
			f.abort()
			return
		}
		if in.stale {
			in.mu.Unlock()
			return
		}
		n, err := 0, in.err
		in.err = nil
		if err == nil {
			n, err = in.str.TryRead(buf)
			if n == 0 && err == nil && in.str.Buffered() {
				n, err = in.str.Read(buf) // a frame header not wholly arrived, another frame, or the end
			}
		}
		if n > 0 && !f.upWrite(st, buf[:n]) {
			in.mu.Unlock()
			return
		}
		// Whether anything is left in the read-ahead is decided here, under the lock the hook's reads take: the
		// hook writes that state from the connection's goroutine, so it must not be read after the unlock
		// (http3.Stream.WaitReadable does).
		wait := n == 0 && err == nil && !in.str.Buffered()
		in.mu.Unlock()
		if err != nil {
			f.upFinish(st, err)
			return
		}
		if wait {
			// The read-ahead was empty. If the hook fills it after the unlock and leaves something for this
			// goroutine, it returns false, which signals the stream's reader: the wait ends and the loop reads.
			in.str.WaitReadableQUIC()
		}
	}
}

// romeRawConn is c's raw connection for romeTryWrite, or nil.
func romeRawConn(c io.Writer) syscall.RawConn {
	sc, ok := c.(syscall.Conn)
	if !ok || !romeTryWriteOK {
		return nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil
	}
	return raw
}
