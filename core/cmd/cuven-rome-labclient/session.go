package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// options are the client's settings (flags in main.go).
type options struct {
	addr          string // the server's host:port
	carrier       string // q, t or auto
	fallbackAfter time.Duration
	early         bool // 0-RTT logins with a stored ticket
	resume        bool // resumable flows and session resumption
	pingEvery     time.Duration
	deadAfter     time.Duration
	bbr           bool          // the client's QUIC sender (uploads) starts as BBRv1, not NewReno
	sender        string        // and becomes this once the handshake is confirmed: bbrq installs BBRv1BDPProbe
	turboUp       uint64        // with it, the uplink's turbo rate in bytes per second; 0: none
	streamWindow  int           // carrier Q's largest stream receive window, bytes
	persona       *persona.Spec // carrier Q's first flight as a browser's (ROME-v1 §4.4); nil: quic-go's own
	turboRate     uint64        // bytes per second, 0: default mode
	padding       uint64
	statePath     string
}

// attachment is one carrier connection with its session stream.
type attachment struct {
	c       conn
	ctrl    *stream
	auth    string
	resumed bool
	wmu     sync.Mutex // session stream writes
	dead    chan struct{}
	once    sync.Once
	pong    atomic.Int64 // unix nanoseconds of the last PONG (or of the attach)
	// fresh is set while a new session's request is unanswered: a flow request sent then says rome-resume: ?0 as
	// the session request does, because the server may verify the flow request first, and a ticket that names a
	// living session would then resume it (with its used flow IDs) instead of starting the new one.
	fresh atomic.Bool
}

func (a *attachment) kill() {
	a.once.Do(func() {
		close(a.dead)
		a.c.close()
	})
}

func (a *attachment) isDead() bool {
	select {
	case <-a.dead:
		return true
	default:
		return false
	}
}

// send writes capsules on the session stream.
func (a *attachment) send(b []byte) error {
	a.wmu.Lock()
	defer a.wmu.Unlock()
	if a.isDead() {
		return errDetached
	}
	_, err := a.ctrl.w.Write(b)
	return err
}

var errDetached = errors.New("rome: no connection")

// client is one Rome session and everything that runs over it.
type client struct {
	opts  options
	link  *rome.Link
	key   ed25519.PrivateKey
	state *state
	ev    *events

	mu       sync.Mutex
	cond     *sync.Cond
	att      *attachment // nil while reconnecting
	gen      uint64      // attachments so far
	flows    map[uint64]*flow
	nextFlow uint64
	udp      map[uint64]*udpForward
	closed   bool

	ackNow chan struct{}
}

func newClient(opts options, link *rome.Link, st *state, ev *events) *client {
	c := &client{opts: opts, link: link, key: link.PrivateKey(), state: st, ev: ev, flows: map[uint64]*flow{},
		udp: map[uint64]*udpForward{}, ackNow: make(chan struct{}, 1)}
	c.cond = sync.NewCond(&c.mu)
	return c
}

// current waits for an attachment newer than gen (0: any) and returns it with its generation.
func (c *client) current(after uint64) (*attachment, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for !c.closed && (c.att == nil || c.gen <= after) {
		c.cond.Wait()
	}
	if c.closed {
		return nil, 0, errors.New("rome: client closed")
	}
	return c.att, c.gen, nil
}

// dial opens a carrier connection: Q, T, or Q with T started after fallbackAfter or Q's failure (auto); the first
// to connect wins and a later one is closed.
func (c *client) dial(ctx context.Context, early bool) (conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	dq := func() (conn, error) {
		q, err := dialQ(ctx, c.link, c.opts.addr, c.state, c.state.remembered(), early, c.opts.bbr, c.opts.streamWindow,
			c.opts.persona)
		if err != nil {
			return nil, err
		}
		installSender(q.c, c.opts.sender, c.opts.turboUp, c.ev)
		return q, nil
	}
	dt := func() (conn, error) { return dialT(ctx, c.link, c.opts.addr, c.state) }
	switch c.opts.carrier {
	case "q":
		return dq()
	case "t":
		return dt()
	}
	return raceDial(dq, dt, c.opts.fallbackAfter)
}

// raceDial runs first, and second once after has passed or first failed; the first to connect wins and a later one
// is closed.
func raceDial(first, second func() (conn, error), after time.Duration) (conn, error) {
	type result struct {
		c   conn
		err error
	}
	results := make(chan result, 2)
	launched, received, tcp := 0, 0, false
	launch := func(f func() (conn, error)) {
		launched++
		go func() {
			cn, err := f()
			results <- result{cn, err}
		}()
	}
	startT := func() {
		if !tcp {
			tcp = true
			launch(second)
		}
	}
	launch(first)
	timer := time.NewTimer(after)
	defer timer.Stop()
	var lastErr error
	for {
		select {
		case <-timer.C:
			startT()
		case r := <-results:
			received++
			if r.err == nil {
				rest := launched - received
				go func() {
					for range rest {
						// Not "late.c != nil": a failed dial's conn is a nil pointer in a non-nil interface.
						if late := <-results; late.err == nil {
							late.c.close()
						}
					}
				}()
				return r.c, nil
			}
			lastErr = r.err
			startT()
			if received == launched {
				return nil, lastErr
			}
		}
	}
}

// attach opens a connection and a session on it: resuming the session when a ticket names it, a new one otherwise.
// It returns the attachment and whether the server resumed the session.
//
// provisional, when set, is called with the attachment as soon as the session request is sent: new flows may then
// follow it without waiting for its answer (§5.4; with a ticket in 0-RTT data they share the first flight, §8.3).
// If attach then fails, the caller ends those flows.
func (c *client) attach(ctx context.Context, wantNew bool, provisional func(*attachment)) (*attachment, error) {
	start := time.Now()
	ticket := c.state.takeTicket()
	early := c.opts.early && ticket != nil
	cn, err := c.dial(ctx, early)
	if err != nil {
		if ticket != nil {
			c.state.putTicket(ticket) // never seen by the server: usable again (ROME-v1 §5.2)
		}
		return nil, err
	}
	sni := strings.ToLower(c.link.SNI)
	var auth rome.Authorization
	sentEarly := false
	if ticket != nil {
		select {
		case <-cn.complete():
		default:
			sentEarly = true
		}
		var export rome.Exporter
		if !sentEarly {
			export = cn.exporter()
		}
		auth, err = rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], sentEarly, export, sni)
	} else {
		<-cn.complete()
		auth, err = rome.KeyAuthorization(c.key, c.link.KeyID, cn.exporter(), sni)
	}
	if err != nil {
		cn.close()
		return nil, err
	}
	a := &attachment{c: cn, auth: auth.String(), dead: make(chan struct{})}
	ctrl, err := cn.open(ctx, sessionRequest(cn, authority(c.link, c.opts.addr), a.auth, wantNew))
	if err != nil {
		cn.close()
		return nil, err
	}
	a.ctrl = ctrl
	a.pong.Store(time.Now().UnixNano())
	if provisional != nil {
		a.fresh.Store(wantNew)
		provisional(a)
	}
	var r response
	select {
	case r = <-ctrl.rsp:
	case <-ctx.Done():
		cn.close()
		return nil, ctx.Err()
	}
	if r.err != nil || r.rsp.StatusCode != http.StatusOK {
		cn.close()
		if r.err != nil {
			if sentEarly && errors.Is(r.err, quic.Err0RTTRejected) {
				c.state.putTicket(ticket) // rejected by TLS, never seen by Rome: usable again (§5.2)
			}
			return nil, r.err
		}
		return nil, fmt.Errorf("%w: HTTP %d %s", errSessionRefused, r.rsp.StatusCode, r.rsp.Header.Get("Proxy-Status"))
	}
	a.fresh.Store(false)
	a.resumed = r.rsp.Header.Get(rome.HeaderResumed) == "?1"
	a.pong.Store(time.Now().UnixNano())
	if q, ok := cn.(*qConn); ok {
		select {
		case <-q.settings():
			c.state.remember(q.serverSettings())
		default:
			go func() {
				select {
				case <-q.settings():
					c.state.remember(q.serverSettings())
				case <-time.After(5 * time.Second):
				}
			}()
		}
	}
	c.ev.log("attach", map[string]any{"carrier": cn.carrier(), "resumed": a.resumed, "ticket": ticket != nil,
		"early": sentEarly, "used_0rtt": cn.used0RTT(), "ms": time.Since(start).Milliseconds()})
	var first []byte
	if c.opts.padding > 0 {
		first = rome.AppendSettings(first, rome.Settings{rome.SettingPadding: c.opts.padding})
	}
	if c.opts.turboRate > 0 {
		first = rome.AppendCC(first, rome.CC{Mode: rome.ModeTurbo, Rate: c.opts.turboRate})
	}
	if len(first) > 0 {
		if err := a.send(first); err != nil {
			a.kill()
			return nil, err
		}
	}
	go c.readCapsules(a)
	if q, ok := cn.(*qConn); ok {
		go c.readDatagrams(a, q)
	}
	return a, nil
}

// readCapsules reads the server's capsules until the session stream ends.
func (c *client) readCapsules(a *attachment) {
	defer a.kill()
	capsules := rome.NewCapsuleReader(a.ctrl.r)
	for {
		typ, value, err := capsules.Next()
		if err != nil {
			if !a.isDead() {
				c.ev.log("control_ended", map[string]any{"err": errString(err)})
			}
			return
		}
		switch typ {
		case rome.CapsuleTicket:
			t, err := rome.ParseTicket(value)
			if err == nil {
				c.state.putTicket(&t)
			}
		case rome.CapsulePong:
			a.pong.Store(time.Now().UnixNano())
		case rome.CapsuleFlowAck:
			acks, err := rome.ParseFlowAcks(value)
			if err != nil {
				return
			}
			c.mu.Lock()
			for _, ack := range acks {
				if f := c.flows[ack.FlowID]; f != nil {
					f.acked(ack.Received)
				}
			}
			c.mu.Unlock()
		case rome.CapsuleCC:
			if cc, err := rome.ParseCC(value); err == nil {
				c.ev.log("cc", map[string]any{"mode": cc.Mode, "rate": cc.Rate, "reason": cc.Reason})
			}
		case rome.CapsuleGoAway:
			reason, _, _ := rome.ParseGoAway(value)
			c.ev.log("goaway", map[string]any{"reason": reason})
		case rome.CapsuleUDPStatus:
			if st, err := rome.ParseUDPStatus(value); err == nil {
				c.ev.log("udp_status", map[string]any{"flow": st.FlowID, "status": st.Status, "error": st.Error})
			}
		case rome.CapsuleDatagram:
			if id, payload, err := rome.ParseDatagramPayload(value); err == nil {
				c.udpDown(id, payload)
			}
		}
	}
}

func (c *client) readDatagrams(a *attachment, q *qConn) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-a.dead
		cancel()
	}()
	for {
		b, err := a.ctrl.q.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if id, payload, err := rome.ParseDatagramPayload(b); err == nil {
			c.udpDown(id, payload)
		}
	}
}

// run keeps the session attached: it pings, declares a silent connection dead, and attaches again, resuming the
// session and its flows when the server still has them.
func (c *client) run(ctx context.Context, first *attachment) {
	c.mu.Lock()
	installed := c.att == first // -pipeline installed it when the session request went out
	c.mu.Unlock()
	if !installed {
		c.install(first)
	}
	for {
		c.mu.Lock()
		a := c.att
		c.mu.Unlock()
		c.supervise(ctx, a)
		if ctx.Err() != nil {
			return
		}
		lost := time.Now()
		c.mu.Lock()
		c.att = nil
		c.mu.Unlock()
		c.ev.log("lost", map[string]any{"carrier": a.c.carrier()})
		for {
			next, err := c.attach(ctx, !c.opts.resume, nil)
			if err == nil {
				if !next.resumed {
					c.abortFlows("session not resumed")
				}
				c.install(next)
				c.ev.log("reattached", map[string]any{"resumed": next.resumed, "stall_ms": time.Since(lost).Milliseconds()})
				break
			}
			c.ev.log("attach_failed", map[string]any{"err": errString(err)})
			if errors.Is(err, errSessionRefused) {
				// The server answered and refused the login (a removed or disabled user, a session limit): no
				// session will resume the waiting flows, so they end here and their local connections close.
				c.abortFlows(err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
}

func (c *client) install(a *attachment) {
	c.mu.Lock()
	c.att = a
	c.gen++
	gen := c.gen
	var flows []*flow
	for _, f := range c.flows {
		flows = append(flows, f)
	}
	c.mu.Unlock()
	c.cond.Broadcast()
	if a.resumed {
		for _, f := range flows {
			go f.reattach(a, gen)
		}
	}
}

// Idle keepalive (ROME-v1 §5.5): with no flow active the client sends a ROME_PADDING capsule of random length after a
// random keepaliveMin to keepaliveMax of quiet. The server answers only with the transport's acknowledgement, so an
// idle minute costs a few packets each way; NAT bindings for UDP commonly last 30 s or more.
const (
	keepaliveMin = 10 * time.Second
	keepaliveMax = 20 * time.Second
	activeFor    = 2 * time.Second // a UDP forwarder counts as active this long after its last datagram
)

// active reports whether a flow needs a live path now: a TCP flow is open, or a UDP forwarder moved a datagram lately.
func (c *client) active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.flows) > 0 {
		return true
	}
	now := time.Now().UnixNano()
	for _, u := range c.udp {
		if now-u.last.Load() < int64(activeFor) {
			return true
		}
	}
	return false
}

func nextKeepalive() time.Time {
	return time.Now().Add(keepaliveMin + time.Duration(mathrand.Int64N(int64(keepaliveMax-keepaliveMin))))
}

// supervise returns when a is dead: its session stream ended, or, while a flow is active, no PONG came for deadAfter.
// While flows are active it sends ROME_PING every pingEvery; while idle, the keepalive above.
func (c *client) supervise(ctx context.Context, a *attachment) {
	ping := time.NewTicker(c.opts.pingEvery)
	defer ping.Stop()
	ack := time.NewTicker(250 * time.Millisecond)
	defer ack.Stop()
	var id uint64
	wasActive := false
	// The keepalive has its own timer, so a long -ping cannot stretch an idle gap past the server's idle timeout.
	keep := time.NewTimer(time.Until(nextKeepalive()))
	defer keep.Stop()
	for {
		select {
		case <-ctx.Done():
			a.kill()
			return
		case <-a.dead:
			return
		case <-keep.C:
			if !c.active() {
				wasActive = false
				_ = a.send(rome.AppendCapsule(nil, rome.CapsulePadding, make([]byte, 16+mathrand.IntN(241))))
			}
			keep.Reset(time.Until(nextKeepalive()))
		case <-ping.C:
			if !c.active() {
				wasActive = false
				continue
			}
			if !wasActive { // the dead-path clock starts when activity does
				wasActive = true
				a.pong.Store(time.Now().UnixNano())
			}
			id++
			_ = a.send(rome.AppendPing(nil, rome.CapsulePing, id, nil))
			keep.Reset(time.Until(nextKeepalive()))
			if time.Since(time.Unix(0, a.pong.Load())) > c.opts.deadAfter {
				c.ev.log("silent", map[string]any{"after_ms": c.opts.deadAfter.Milliseconds()})
				a.kill()
				return
			}
		case <-ack.C:
			c.sendAcks(a)
		case <-c.ackNow:
			c.sendAcks(a)
		}
	}
}

// sendAcks sends one ROME_FLOW_ACK with every resumable flow's grown downlink count (§6.5).
func (c *client) sendAcks(a *attachment) {
	c.mu.Lock()
	var acks []rome.FlowAck
	for id, f := range c.flows {
		if n, ok := f.ackDue(); ok {
			acks = append(acks, rome.FlowAck{FlowID: id, Received: n})
		}
	}
	c.mu.Unlock()
	if len(acks) > 0 {
		_ = a.send(rome.AppendFlowAcks(nil, acks))
	}
}

func (c *client) requestAck() {
	select {
	case c.ackNow <- struct{}{}:
	default:
	}
}

// errSessionRefused is a login the server answered with a status other than 200.
var errSessionRefused = errors.New("session refused")

func (c *client) abortFlows(reason string) {
	c.mu.Lock()
	flows := c.flows
	c.flows = map[uint64]*flow{}
	c.mu.Unlock()
	for _, f := range flows {
		f.fail(reason)
	}
}

func (c *client) removeFlow(id uint64) {
	c.mu.Lock()
	delete(c.flows, id)
	c.mu.Unlock()
}

func (c *client) close() {
	c.mu.Lock()
	c.closed = true
	a := c.att
	c.mu.Unlock()
	c.cond.Broadcast()
	if a != nil {
		a.kill()
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, io.EOF) {
		return "EOF"
	}
	return err.Error()
}

// remembered converts settings for the state file.
func settingsOf(s *http3.Settings) *http3.Settings {
	if s == nil {
		return nil
	}
	return &http3.Settings{EnableDatagrams: s.EnableDatagrams, EnableExtendedConnect: s.EnableExtendedConnect}
}
