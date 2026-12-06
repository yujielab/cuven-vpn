package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

const (
	upLimit  = 8 << 20  // uplink bytes kept for resumption, the server's default RESUME_BUFFER; past it the flow stops being resumable (§6.5)
	ackEvery = 64 << 10 // downlink growth that asks for a FLOW_ACK at once
)

// flow is one TCP flow: a local connection carried as a CONNECT request, resumable with -resume (ROME-v1 §6.5).
type flow struct {
	c      *client
	id     uint64
	target string
	local  net.Conn

	wmu sync.Mutex // writes to the current stream: the uplink pump and a resume's resend
	mu  sync.Mutex
	cnd *sync.Cond

	resumable bool
	str       *stream
	att       *attachment
	writable  bool // the uplink may write to str
	active    bool // the downlink may read str
	recv      uint64
	ackedOut  uint64
	up        []byte // uplink bytes from upBase that the server has not acknowledged
	upBase    uint64
	read      uint64 // uplink bytes read from the local connection
	wrote     uint64 // uplink offset written to str
	upEOF     bool
	downEOF   bool
	failed    bool
}

func (c *client) openFlow(local net.Conn, target string) error {
	a, _, err := c.current(0)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.nextFlow++
	id := c.nextFlow
	f := &flow{c: c, id: id, target: target, local: local, resumable: c.opts.resume}
	f.cnd = sync.NewCond(&f.mu)
	c.flows[id] = f
	c.mu.Unlock()
	h := http.Header{rome.HeaderPad: {rome.RandomPad(16)}}
	if f.resumable {
		h.Set(rome.HeaderFlow, strconv.FormatUint(id, 10))
	}
	if a.fresh.Load() {
		h.Set(rome.HeaderResume, "?0")
	}
	s, err := a.c.open(context.Background(), request(target, a.auth, h))
	if err != nil {
		c.removeFlow(id)
		return err
	}
	f.mu.Lock()
	f.str, f.att, f.writable = s, a, true
	f.mu.Unlock()
	go f.activate(s, a)
	go f.pumpUp()
	go f.pumpDown()
	return nil
}

// activate waits for a new flow's response.
func (f *flow) activate(s *stream, a *attachment) {
	r := <-s.rsp
	if r.err != nil || r.rsp.StatusCode != http.StatusOK {
		if f.resumable && a.isDead() {
			return // the resume decides
		}
		if r.err != nil {
			f.fail("flow: " + r.err.Error())
		} else {
			f.fail(fmt.Sprintf("flow: HTTP %d %s", r.rsp.StatusCode, r.rsp.Header.Get("Proxy-Status")))
		}
		return
	}
	f.mu.Lock()
	if f.str == s {
		f.active = true
	}
	f.mu.Unlock()
	f.cnd.Broadcast()
}

// reattach re-requests the flow on a resumed session (§6.5): the server resends the downlink from what this side
// received, and this side resends the uplink from what the server reports.
func (f *flow) reattach(a *attachment, gen uint64) {
	f.mu.Lock()
	if f.failed || !f.resumable || (f.upEOF && f.downEOF) {
		f.mu.Unlock()
		if !f.resumable {
			f.fail("flow: not resumable")
		}
		return
	}
	recv := f.recv
	f.writable, f.active = false, false
	f.mu.Unlock()
	h := http.Header{rome.HeaderFlow: {rome.FlowHeader{ID: f.id, Offset: recv, Resume: true}.String()}}
	s, err := a.c.open(context.Background(), request(f.target, a.auth, h))
	if err != nil {
		f.fail("resume: " + err.Error())
		return
	}
	r := <-s.rsp
	if r.err != nil || r.rsp.StatusCode != http.StatusOK {
		if r.err != nil {
			f.fail("resume: " + r.err.Error())
		} else {
			f.fail(fmt.Sprintf("resume: HTTP %d", r.rsp.StatusCode))
		}
		return
	}
	fh, err := rome.ParseFlowHeader(r.rsp.Header.Get(rome.HeaderFlow))
	if err != nil || !fh.Resume {
		f.fail("resume: no offset")
		return
	}
	f.wmu.Lock()
	f.mu.Lock()
	if fh.Offset < f.upBase || fh.Offset > f.read {
		f.mu.Unlock()
		f.wmu.Unlock()
		f.fail("resume: offset outside the kept uplink")
		return
	}
	resend := append([]byte(nil), f.up[fh.Offset-f.upBase:]...)
	f.str, f.att = s, a
	upEOF := f.upEOF
	f.mu.Unlock()
	if len(resend) > 0 {
		if _, err := s.w.Write(resend); err != nil {
			f.wmu.Unlock()
			return // the new connection died as well; the next resume tries again
		}
	}
	f.mu.Lock()
	f.wrote = fh.Offset + uint64(len(resend))
	f.writable, f.active = true, true
	f.mu.Unlock()
	if upEOF {
		_ = s.w.Close()
	}
	f.wmu.Unlock()
	f.cnd.Broadcast()
	f.c.ev.log("flow_resumed", map[string]any{"flow": f.id, "recv": recv, "server_recv": fh.Offset, "resent": len(resend)})
}

func (f *flow) pumpUp() {
	buf := make([]byte, 32<<10)
	for {
		n, err := f.local.Read(buf)
		if n > 0 {
			f.mu.Lock()
			start := f.read
			f.read += uint64(n)
			if f.resumable {
				if len(f.up)+n > upLimit {
					f.resumable, f.up = false, nil
				} else {
					f.up = append(f.up, buf[:n]...)
				}
			}
			f.mu.Unlock()
			if !f.writeUp(buf[:n], start) {
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				f.fail("local: " + err.Error())
				return
			}
			f.wmu.Lock()
			f.mu.Lock()
			f.upEOF = true
			s, ok := f.str, f.writable
			f.mu.Unlock()
			if ok {
				_ = s.w.Close() // the client's FIN
			}
			f.wmu.Unlock()
			f.finishIfDone()
			return
		}
	}
}

// writeUp writes b, uplink bytes from offset start, to the current stream unless a resume already resent them.
func (f *flow) writeUp(b []byte, start uint64) bool {
	end := start + uint64(len(b))
	for {
		f.wmu.Lock()
		f.mu.Lock()
		s, ok, wrote, failed, resumable := f.str, f.writable, f.wrote, f.failed, f.resumable
		a := f.att
		f.mu.Unlock()
		if failed {
			f.wmu.Unlock()
			return false
		}
		if ok {
			if wrote >= end {
				f.wmu.Unlock()
				return true
			}
			skip := uint64(0)
			if wrote > start {
				skip = wrote - start
			}
			_, err := s.w.Write(b[skip:])
			if err == nil {
				f.mu.Lock()
				f.wrote = end
				f.mu.Unlock()
				f.wmu.Unlock()
				return true
			}
			f.wmu.Unlock()
			if !resumable || !a.isDead() {
				f.fail("uplink: " + err.Error())
				return false
			}
			f.waitNewStream(s)
			continue
		}
		f.wmu.Unlock()
		f.waitNewStream(nil)
	}
}

// waitNewStream waits until the flow has a writable stream other than old, or failed.
func (f *flow) waitNewStream(old *stream) {
	f.mu.Lock()
	for !f.failed && (!f.writable || f.str == old) {
		f.cnd.Wait()
	}
	f.mu.Unlock()
}

func (f *flow) pumpDown() {
	buf := make([]byte, 64<<10)
	var last *stream
	for {
		f.mu.Lock()
		for !f.failed && (!f.active || f.str == last) {
			f.cnd.Wait()
		}
		if f.failed {
			f.mu.Unlock()
			return
		}
		s, a := f.str, f.att
		f.mu.Unlock()
		last = s
		for {
			n, err := s.r.Read(buf)
			if n > 0 {
				// Count the bytes before writing them to the local connection, and only while s is the flow's stream:
				// a resume asks the server to carry on from recv, so recv must cover what this goroutine holds and
				// will still write (a slow reader blocks the write for long), and nothing read from the old stream
				// after the resume took recv may be written (the server sends it again).
				f.mu.Lock()
				stale := !f.active || f.str != s
				if !stale {
					f.recv += uint64(n)
				}
				due := f.resumable && f.recv-f.ackedOut >= ackEvery
				f.mu.Unlock()
				if stale {
					break // wait for the resumed stream
				}
				if _, werr := f.local.Write(buf[:n]); werr != nil {
					f.fail("local write: " + werr.Error())
					return
				}
				if due {
					f.c.requestAck()
				}
			}
			if err == nil {
				continue
			}
			if errors.Is(err, io.EOF) {
				f.mu.Lock()
				f.downEOF = true
				f.mu.Unlock()
				if cw, ok := f.local.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite() // the destination's FIN
				}
				f.finishIfDone()
				return
			}
			if f.resumable && a.isDead() {
				break // wait for the resume
			}
			f.fail("downlink: " + err.Error())
			return
		}
	}
}

// ackDue returns the downlink count to acknowledge, if it grew; the caller holds c.mu.
func (f *flow) ackDue() (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.resumable || f.recv <= f.ackedOut {
		return 0, false
	}
	f.ackedOut = f.recv
	return f.recv, true
}

// acked drops uplink bytes the server has received.
func (f *flow) acked(n uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n <= f.upBase || !f.resumable {
		return
	}
	drop := min(n-f.upBase, uint64(len(f.up)))
	f.up = f.up[drop:]
	f.upBase += drop
}

func (f *flow) finishIfDone() {
	f.mu.Lock()
	done := f.upEOF && f.downEOF && !f.failed
	var final uint64
	var a *attachment
	if done {
		f.failed = true // finished: nothing waits any longer
		if f.resumable && f.recv > f.ackedOut {
			final, a, f.ackedOut = f.recv, f.att, f.recv
		}
	}
	f.mu.Unlock()
	if done {
		// The last ROME_FLOW_ACK (§6.5) goes out before the flow is forgotten: the periodic acknowledgement only sees
		// flows the client still has, and the server keeps a resumable flow, and its slot of the user's flow limit,
		// until the client has acknowledged every downlink byte.
		if a != nil {
			_ = a.send(rome.AppendFlowAcks(nil, []rome.FlowAck{{FlowID: f.id, Received: final}}))
		}
		f.cnd.Broadcast()
		f.c.removeFlow(f.id)
		_ = f.local.Close()
	}
}

func (f *flow) fail(reason string) {
	f.mu.Lock()
	if f.failed {
		f.mu.Unlock()
		return
	}
	f.failed = true
	s := f.str
	f.mu.Unlock()
	f.cnd.Broadcast()
	if s != nil && s.abort != nil {
		s.abort()
	}
	_ = f.local.Close()
	f.c.removeFlow(f.id)
	f.c.ev.log("flow_failed", map[string]any{"flow": f.id, "reason": reason, "t": time.Now().UnixMilli()})
}
