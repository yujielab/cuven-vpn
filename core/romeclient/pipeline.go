package romeclient

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Connect time (R18 experiments, core/rome/exp; both off by default, neither applies in 高安全模式).
//
// Without them a start costs three round trips to the first destination byte: the handshake, the session request
// and its 200, then the first flow. ROME-v1 §5.4 lets flow requests follow the session request at once, and §8.3
// lets both ride in a 0-RTT flight.
//
// pipeline: once the handshake is done (server authenticated by pin or WebPKI, X25519MLKEM768 verified) and the
// session request is written, the attachment is offered: Start returns, so the engine opens the tunnel, and OpenTCP
// sends its CONNECT and the device's first bytes right behind the session request. Two round trips. What this
// exposes when the session is then refused (a disabled user, a spent ticket, 429/503): the flow's destination
// address and its first bytes were sent, under 1-RTT keys, to the authenticated server, which a moment later would
// have got them anyway had it said 200. Nothing goes to a party that is not the link's server, and nothing is
// replayable (1-RTT keys).
//
// early-flows: with a ticket and 0-RTT (Config.AllowEarly, the server's EARLY_DATA setting), the attachment is
// offered as soon as the session request is written into the 0-RTT flight, and flow requests ride in that flight.
// One round trip for a flow that starts with a TLS ClientHello. 0-RTT data can be replayed (rome/early.go), so an
// early flow sends before the handshake only its CONNECT and, when the device's first bytes are one, a TLS
// ClientHello (rome.ClientHelloLen); the rest of its uplink waits for the installed attachment. "early-flows=any"
// sends any first bytes up to rome.MaxEarlyFlowData, as §8.3 allows: for lab measurement only, since it relies on
// the relay's single-use tickets alone and a refused flight then fails such a flow instead of sending it again.
//
// In both, nothing a flow receives reaches the device before the attachment is installed (the session's 200 and,
// after 0-RTT, the verified key exchange), and a flow on an attachment that is given up instead is asked for again
// on the next one only when everything it had sent is a ClientHello or nothing; otherwise it is reset, as a lost
// connection resets a flow that cannot be resumed.
const (
	expPipeline   = "pipeline"
	expEarlyFlows = "early-flows"
	// start-new: Start asks the server for a new session. Without it a session started with a ticket from an
	// earlier process (the keychain's) resumes that process's session when the server still keeps it (it was not
	// closed cleanly, within the resume grace), and this one's flow IDs, which start at 1 again, are then refused
	// as reused (HTTP 400) until they pass the earlier session's.
	expStartNew = "start-new"
)

type earlyMode int

const (
	earlyOff  earlyMode = iota
	earlySafe           // the CONNECT, and a TLS ClientHello
	earlyAny            // any first bytes up to rome.MaxEarlyFlowData (lab)
)

// offers reports whether an attachment whose session request was just written is offered to flows before its 200.
func (s *Session) offers(sentEarly bool) bool {
	if sentEarly {
		return s.earlyFlows != earlyOff
	}
	return s.pipeline
}

// offer makes a the attachment new flows use until one is installed.
func (s *Session) offer(a *attachment) {
	s.mu.Lock()
	if !s.ended {
		s.pre = a
	}
	s.mu.Unlock()
	s.cond.Broadcast()
	s.offerOnce.Do(func() { close(s.offered) })
}

// withdraw gives up an offered attachment that was not installed: refused, unanswered or lost.
func (s *Session) withdraw(a *attachment) {
	s.mu.Lock()
	if s.pre == a {
		s.pre = nil
	}
	s.mu.Unlock()
	a.refused.Store(true)
	a.kill()
}

// startOffering is Start with the experiments on: it returns once the first session request is written (the
// attachment is offered), or with the attach's error when that comes first. The attach then goes on by itself:
// installed, the session runs as after Start; failed, the session ends with the error (Done, Err), as a refused
// re-attach ends it.
func (s *Session) startOffering(ctx context.Context) error {
	actx, cancel := context.WithCancel(s.ctx)
	stop := context.AfterFunc(ctx, cancel) // the caller's context bounds the attach while Start waits
	done := make(chan error, 1)
	crash.Go("romeclient.start", func() {
		defer cancel()
		a, err := s.attach(actx, s.startNew)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil && s.ctx.Err() == nil && errors.Is(err, context.Canceled) {
				err = cerr
			}
			s.end(err)
			done <- err
			return
		}
		if !s.install(a) {
			done <- ErrSessionEnded
			return
		}
		done <- nil
		s.run(a)
	})
	select {
	case err := <-done:
		stop()
		return err
	case <-s.offered:
		stop()
		return nil
	}
}

// udpOfferWait bounds how long a UDP payload waits for an offered attachment to be installed.
const udpOfferWait = 3 * time.Second

// awaitOffered waits while an attachment is offered and none is installed, until it is installed or given up: UDP
// flows open on installed attachments only, and without the wait a payload sent in that round trip would be dropped.
func (s *Session) awaitOffered() {
	if !s.pipeline && s.earlyFlows == earlyOff {
		return
	}
	s.mu.Lock()
	p, installed := s.pre, s.att != nil
	s.mu.Unlock()
	if p == nil || installed {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, udpOfferWait)
	defer cancel()
	p.waitReady(ctx)
}

// isReady reports whether a is installed, or was never offered before it was.
func (a *attachment) isReady() bool {
	if a.ready == nil {
		return true
	}
	select {
	case <-a.ready:
		return true
	default:
		return false
	}
}

// waitReady waits until a is installed; false when it died first or ctx ended.
func (a *attachment) waitReady(ctx context.Context) bool {
	if a.isReady() {
		return true
	}
	select {
	case <-a.ready:
		return true
	case <-a.dead:
	case <-a.c.Done():
	case <-ctx.Done():
	}
	return a.isReady()
}

// holding reports whether flows on a may send only what is safe to send twice: its session request went in 0-RTT
// and the handshake is not verified yet.
func (a *attachment) holding() bool { return a.hold && !a.isReady() }

// earlyLimit is the uplink offset a flow may send up to while its attachment is holding. f.mu is held.
func (f *flow) earlyLimitLocked() uint64 {
	if f.s.earlyFlows == earlyAny {
		return rome.MaxEarlyFlowData
	}
	return uint64(f.hello)
}

// restartableLocked reports whether the flow may be asked for again from its first byte: everything it kept is still
// there, and everything it wrote to its stream is a TLS ClientHello or nothing (rome/early.go), so the destination
// loses nothing if the first request was served after all. f.mu is held.
func (f *flow) restartableLocked() bool {
	return f.wrote <= uint64(f.hello) && f.buf.Resumable()
}

// flowHeader is a new flow's request header.
func (f *flow) header() http.Header {
	return http.Header{rome.HeaderPad: {rome.RandomPad(16)}, rome.HeaderFlow: {strconv.FormatUint(f.id, 10)}}
}

// restart asks for the flow again on a, an installed attachment, after the offered attachment it was requested on
// was given up: a new request under the same flow ID (the session is a new one, or never saw the ID; a server that
// did refuses it and the flow is reset), then everything the device has sent so far.
func (f *flow) restart(a *attachment, gen uint64) {
	ctx, cancel := context.WithTimeout(f.s.ctx, 15*time.Second)
	defer cancel()
	str, err := a.c.Open(ctx, request(f.target, a.auth, f.header()))
	if err != nil {
		if !f.staleResume(a, gen) {
			f.lose(err)
		}
		return
	}
	f.wmu.Lock()
	resend, ok := f.buf.From(0)
	f.mu.Lock()
	if f.resumeGen != gen || a.isDead() || f.failed != nil || f.finished {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		return
	}
	if !ok {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		f.lose(errors.New("romeclient: the flow's first bytes are no longer kept"))
		return
	}
	f.str, f.att, f.fresh = str, a, str
	upEOF := f.upEOF
	f.mu.Unlock()
	if len(resend) > 0 {
		if _, err := str.Write(resend); err != nil {
			f.wmu.Unlock()
			if !f.staleResume(a, gen) {
				str.Reset()
				f.lose(err)
			}
			return
		}
	}
	f.mu.Lock()
	if f.resumeGen != gen || f.failed != nil || f.str != str {
		f.mu.Unlock()
		f.wmu.Unlock()
		str.Reset()
		return
	}
	f.wrote = uint64(len(resend))
	f.writable = true
	f.mu.Unlock()
	if upEOF {
		_ = str.CloseWrite()
	}
	f.wmu.Unlock()
	f.cnd.Broadcast()
	f.activateAsync(str, a)
}
