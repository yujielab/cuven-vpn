package romeclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Session is one Rome session: it lives on one connection at a time (an attachment) and moves to a new one on
// Reconnect or when the connection is lost (spec §8.2). Lifted from cuven-rome-labclient's client/attach/run with the
// lab's options replaced by Config, and its event log dropped.
type Session struct {
	cfg     Config
	key     ed25519.PrivateKey
	tickets TicketStore
	udp     udpMux

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once

	mu    sync.Mutex
	cond  *sync.Cond
	att   *attachment // nil while reconnecting
	gen   uint64
	flows map[uint64]flowHandle
	stats Stats
	err   error

	nextFlow    atomic.Uint64
	reconnect   chan ReconnectReason
	ended       bool // end ran (under mu): install refuses
	check       chan struct{}
	pathChanged chan struct{} // a path change while re-attaching: retry now (backoff)
	retry       time.Duration // the next re-attach delay; 0: retryBase
	retrySince  time.Time     // when this series of re-attach delays began (recover-retry)
	waiting     atomic.Int32  // opens waiting for an attachment (recover.go: demand)
	// supParked: supervise waits for the keepalive's tick alone (quiet.go); supWake brings back the next tick.
	supParked atomic.Bool
	supWake   chan struct{}
	// silence and pingDraw are a test's idle keepalive and ping gap draws; nil otherwise.
	silence, pingDraw func() time.Duration
	pathReset         time.Time    // the last path change that reset the backoff (at most one per pathResetEvery)
	pathBypass        bool         // that path change was not yet used: the next re-attach skips the backoff
	qSeen             atomic.Bool  // carrier Q carried the session on this network (recover-return-q, recover.go)
	qTried            atomic.Bool  // an early carrier Q went unheard and T took over: QUIC is untried here, not blocked
	qTriedLeft        atomic.Int32 // the return tries left on qTried's account, for the network and not per attachment
	qProofMu          sync.Mutex
	qProof            chan struct{} // closed once QUIC is shown to work on this network while T carries the session
	qSpare            *spareQ       // the race's losing Q connection, kept for returnToQ (cold-keep-q); under qProofMu
	qGen              uint64        // the path's generation, a new one at every path change; under qProofMu
	returned          *attachment   // a Q attachment returnToQ made, for run to install (under mu)
	// resumeBytes are the uplink bytes the session's flows keep for resumption (S1, resume.go), within
	// maxSendBufferTotal.
	resumeBytes atomic.Int64

	// Capsule readers can overlap. Only the latest accepted login may
	// update the ticket store, even before install publishes it to flows.
	ticketMu    sync.Mutex
	ticketEpoch uint64

	// R18 experiments (pipeline.go), read once in New; all off without their switches.
	pipeline   bool        // flows follow a session request that is sent, not yet answered (1-RTT keys)
	earlyFlows earlyMode   // flows follow the session request in a 0-RTT flight
	pre        *attachment // mu: the attachment offered before its session request was answered
	offered    chan struct{}
	offerOnce  sync.Once
}

// flowHandle is what the session needs from a TCP flow (R2): acknowledgements, and moving to a new attachment.
type flowHandle interface {
	acked(received uint64)
	reattach(a *attachment, resumed bool)
	active() bool
	// abort ends the flow with err (the session ended): Read and Write return it, its stream is reset.
	abort(err error)
}

// New returns a session for cfg; Start connects it.
func New(cfg Config) *Session {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{cfg: cfg, key: cfg.Link.PrivateKey(), ctx: ctx, cancel: cancel, done: make(chan struct{}),
		flows: map[uint64]flowHandle{}, reconnect: make(chan ReconnectReason, 1), check: make(chan struct{}, 1),
		pathChanged: make(chan struct{}, 1), supWake: make(chan struct{}, 1)}
	s.cond = sync.NewCond(&s.mu)
	s.cfg.demand = s.demand // recover.go
	s.qProof = make(chan struct{})
	s.cfg.quicProven = s.proveQUIC
	s.cfg.keepQUIC = s.keepQUIC
	s.tickets = cfg.Tickets
	if s.tickets == nil || cfg.HighSecurity {
		s.tickets = noTickets{} // 高安全模式: nothing kept beyond this connection, no 0-RTT
	}
	s.udp = newUDPMux(s)
	s.offered = make(chan struct{})
	if !cfg.HighSecurity { // 高安全模式: nothing before the session's 200, with or without the switches
		s.pipeline = exp.On(expPipeline)
		if v, on := exp.Value(expEarlyFlows); on && cfg.AllowEarly {
			s.earlyFlows = earlySafe
			if v == "any" {
				s.earlyFlows = earlyAny
			}
		}
	}
	return s
}

// Errors the engine reports.
var (
	// ErrRefused: the server answered the session request with anything but 200 (a refused login looks like the
	// website, spec §10.1), or with 429/503 (limits).
	ErrRefused  = errors.New("romeclient: the server refused the session")
	errDetached = errors.New("romeclient: no connection")
)

// Start dials, sends the session request and waits for its 200 (spec §5). Flows opened meanwhile wait for the
// attachment; with pipelining (R2) they follow the session request at once.
func (s *Session) Start(ctx context.Context) error {
	if s.pipeline || s.earlyFlows != earlyOff {
		return s.startOffering(ctx)
	}
	a, err := s.attach(ctx, startFresh, nil)
	if err != nil {
		s.end(err)
		return err
	}
	if !s.install(a) {
		return ErrSessionEnded // closed while Start attached (review G); install closed the connection
	}
	crash.Go("romeclient.run", func() { s.run(a) })
	return nil
}

// startFresh is what Start's attach asks for: always a new session. A Session that was never installed has no flow
// to resume, and a ticket it starts with may name an earlier process's session (the keychain's tickets after an
// exit without a clean close, within the resume grace): resuming that one would restart its flow IDs at 1, which the
// server refuses as reused (HTTP 400). rome-resume: ?0 (spec §8.2) also makes the server end the stale session.
// Re-attaches (run) resume.
const startFresh = true

// attach opens a connection and a session on it: with a ticket a type 2 request (resuming the session when the ticket
// names a living one), otherwise a type 1 login. A spent ticket (any non-200 answer to a type 2 request) is dropped and
// the login retried once with the key on a new connection.
//
// gate is recover-keep's standby attach (recover.go; nil otherwise): never in 0-RTT, and its session request waits
// for the gate.
func (s *Session) attach(ctx context.Context, wantNew bool, gate *standbyGate) (*attachment, error) {
	ticket, early, _ := s.tickets.Take()
	if s.cfg.HighSecurity || !s.cfg.AllowEarly || gate != nil {
		early = nil
	}
	only := CarrierKind(0)
	a, err := s.attachWith(ctx, ticket, early, wantNew, 0, gate)
	if errors.Is(err, errUnheard) {
		// The early Q's server stayed silent (fix-check D): its ticket is back in the store; carrier T now, when
		// the order has it. A Q-only order dials Q again without 0-RTT instead: T is never dialed against it.
		if slices.Contains(carrierOrder(&s.cfg), CarrierT) {
			only = CarrierT
			// Silence on a 0-RTT flight is a lost flight as often as a block: returnToQ tries, returnTries times
			// in all for this mark, however many T attachments follow (recover.go).
			if !s.qTried.Swap(true) {
				s.qTriedLeft.Store(returnTries)
			}
		}
		ticket, _, _ = s.tickets.Take()
		a, err = s.attachWith(ctx, ticket, nil, wantNew, only, gate)
	}
	if err != nil && ticket != nil && errors.Is(err, ErrRefused) {
		a, err = s.attachWith(ctx, nil, nil, wantNew, only, gate)
	}
	return a, err
}

// errUnheard is an early carrier Q whose server sent nothing within T's head start.
var errUnheard = errors.New("romeclient: no answer on the early QUIC connection")

func (s *Session) attachWith(ctx context.Context, ticket *rome.TicketCapsule, early *EarlyState, wantNew bool,
	only CarrierKind, gate *standbyGate) (att *attachment, err error) {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var offer *attachment
	defer func() {
		if err != nil && offer != nil {
			s.withdraw(offer) // flows that followed the request restart on the next attachment, or fail (pipeline.go)
		}
	}()
	// QUIC retains this callback for the life of the connection. A new
	// dial must wait for its own RESUME_BUFFER, even during a handover.
	a := &attachment{s: s}
	cfg := s.cfg
	cfg.streamWindow = a.streamWindow
	// What this dial's race reports later about QUIC (race.go, settleQUIC) counts only while the path it ran on
	// is the session's: a path change within the grace must not let the old network's Q prove, or be kept for,
	// the new one.
	gen := s.quicGen()
	cfg.quicProven = func() { s.proveQUICOn(gen) }
	cfg.keepQUIC = func(c Carrier, rebind func(limit func() (uint64, bool))) bool { return s.keepQUICOn(gen, c, rebind) }
	if only != 0 { // this carrier alone
		cfg.Order = []CarrierKind{only}
	}
	var c Carrier
	if sp, ok := ctx.Value(spareKey{}).(*spareQ); ok && sp != nil {
		// returnToQ adopts the race's kept Q connection (recover.go, cold-keep-q): no dial. Its receive-window
		// limit becomes this attachment's before anything is requested on it.
		sp.rebind(a.streamWindow)
		c = sp.c
	} else {
		c, err = dialRace(dctx, &cfg, s.tickets.TLSCache(), early)
	}
	if err != nil {
		if ticket != nil {
			s.tickets.Put(*ticket) // never seen by the server: usable again (spec §5.2)
		}
		return nil, err
	}
	var auth rome.Authorization
	sentEarly := false
	if ticket != nil {
		if h, ok := c.(interface{ Handshaking() bool }); ok {
			// The transport itself (review E): HandshakeComplete closes only after the PQ check, on a background
			// goroutine, so it lags a handshake that already completed; the request would then go out marked early,
			// without the exporter binding, on a 1-RTT connection.
			sentEarly = early != nil && h.Handshaking()
		} else {
			select {
			case <-c.HandshakeComplete():
			default:
				sentEarly = early != nil
			}
		}
		if !sentEarly {
			if err := waitHandshake(dctx, c); err != nil {
				_ = c.Close()
				return nil, err
			}
		}
		var export rome.Exporter
		if !sentEarly {
			export = c.Exporter()
		}
		auth, err = rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], sentEarly, export, c.ServerName())
	} else {
		if err := waitHandshake(dctx, c); err != nil {
			_ = c.Close()
			return nil, err
		}
		auth, err = rome.KeyAuthorization(s.key, s.cfg.Link.KeyID, c.Exporter(), c.ServerName())
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if gate != nil && !gate.commit() {
		// The connection the session has answered first (recover-keep): nothing of the session goes on this one.
		_ = c.Close()
		if ticket != nil {
			s.tickets.Put(*ticket)
		}
		return nil, errStoodDown
	}
	a.c, a.auth = c, auth.String()
	a.dead, a.ctrlq = make(chan struct{}), make(chan []byte, ctrlQueue)
	// The session request goes out only now, after dialRace returned the connection: never on a connection that
	// is still being chosen (R1 NIT). In 0-RTT it is the early flight; otherwise the handshake is already verified.
	ctrl, err := c.Open(dctx, s.sessionRequest(c, a.auth, wantNew))
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	a.ctrl = ctrl
	crash.Go("romeclient.writeControl", a.writeControl)
	a.pong.Store(s.cfg.Now().UnixNano())
	if s.offers(sentEarly) {
		// The session request is written: flows may follow it now (spec §5.4), in the 0-RTT flight too (§8.3) within
		// what is safe to send twice (pipeline.go).
		a.hold, a.ready, a.wantNew = sentEarly, make(chan struct{}), wantNew
		offer = a
		s.offer(a)
	}
	rctx, rcancel := context.WithCancel(dctx)
	defer rcancel()
	var unheard atomic.Bool
	if h, ok := c.(heardCarrier); ok && sentEarly {
		// The early login went out at once; a server silent past T's head start (a UDP black hole) gives way to T
		// (fix-check D). Its ticket goes back: the server never answered, and it enforces single use itself.
		go func() {
			t := time.NewTimer(headStart(s.cfg.Network))
			defer t.Stop()
			select {
			case <-h.Heard():
			case <-rctx.Done():
			case <-t.C:
				unheard.Store(true)
				_ = c.Close()
				rcancel()
			}
		}()
	}
	rsp, err := ctrl.Response(rctx)
	if err != nil {
		_ = c.Close()
		if unheard.Load() {
			s.tickets.Put(*ticket)
			return nil, errUnheard
		}
		if sentEarly && errors.Is(err, quic.Err0RTTRejected) {
			s.tickets.Put(*ticket) // rejected by TLS, never seen by Rome: usable again (spec §5.2)
		}
		return nil, err
	}
	if rsp.StatusCode != http.StatusOK {
		_ = c.Close()
		return nil, fmt.Errorf("%w: HTTP %d %s", ErrRefused, rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
	}
	if sentEarly {
		// A 0-RTT attachment is used for nothing more until its handshake is verified (X25519MLKEM768). A failure
		// closes it and the ticket stays spent: the server has seen it (R1, fail closed).
		if err := waitHandshake(dctx, c); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	s.ticketMu.Lock()
	if ctx.Value(provisionalKey{}) != nil {
		// A return try's attachment (recover.go): it may be discarded, so it takes no epoch yet. The attachment the
		// session is on keeps receiving its tickets, and what this one is sent is held until it is installed.
		a.provisional = true
	} else {
		s.ticketEpoch++
		a.ticketEpoch = s.ticketEpoch
	}
	s.ticketMu.Unlock()
	a.resumed = rsp.Header.Get(rome.HeaderResumed) == "?1"
	a.early = sentEarly && c.Early()
	a.pong.Store(s.cfg.Now().UnixNano())
	crash.Go("romeclient.readCapsules", func() { s.readCapsules(a) })
	if c.Kind() == CarrierQ {
		crash.Go("romeclient.readDatagrams", func() { s.readDatagrams(a) })
	}
	return a, nil
}

func waitHandshake(ctx context.Context, c Carrier) error {
	select {
	case <-c.HandshakeComplete():
		return nil
	case <-c.Done():
		return errDetached
	case <-ctx.Done():
		return ctx.Err()
	}
}

// authority is the session request's :authority: the SNI, or the address literal (spec §5.1). The address is the
// link's first entrance: the server does not check it (spec §5.2 binds A to the SNI).
func (s *Session) authority() string {
	l := &s.cfg.Link
	port := strconv.Itoa(int(l.Port))
	if l.SNI != "" {
		return net.JoinHostPort(l.SNI, port)
	}
	if len(l.Hosts) > 0 {
		return net.JoinHostPort(l.Hosts[0].String(), port)
	}
	return ""
}

// request builds a CONNECT with the connection's authorization value (spec §5.2 "one value per connection").
func request(target, auth string, extra http.Header) *http.Request {
	h := http.Header{"Authorization": {auth}, "User-Agent": {""}}
	for k, v := range extra {
		h[k] = v
	}
	return &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target}, Header: h}
}

// sessionRequest is the carrier's session request (spec §5.1).
func (s *Session) sessionRequest(c Carrier, auth string, newSession bool) *http.Request {
	extra := http.Header{rome.HeaderPad: {rome.RandomPad(32)}}
	if newSession {
		extra.Set(rome.HeaderResume, "?0")
	}
	target := s.authority()
	if c.Kind() == CarrierT {
		extra.Set(rome.HeaderSession, "?1")
		return request(target, auth, extra)
	}
	r := request(target, auth, extra)
	r.Proto = "rome"
	r.URL = &url.URL{Scheme: "https", Host: target, Path: "/"}
	return r
}

// install makes a the current attachment and moves the flows to it. It reports false, and closes a, when the
// session ended meanwhile (review G: a Close during an attach must not leak the new connection).
func (s *Session) install(a *attachment) bool {
	// A return try's attachment (recover.go) becomes the session's here: its tickets count from now, and what it
	// was sent before is stored. Every other attachment took its epoch when it attached; promote leaves it alone.
	s.promote(a)
	a.installed.Store(s.cfg.Now().UnixNano())
	s.mu.Lock()
	if s.pre == a {
		s.pre = nil
	}
	if s.ended || s.ctx.Err() != nil {
		s.mu.Unlock()
		a.kill()
		return false
	}
	// A Reconnect queued while re-attaching was for the connection that is already gone: it must not tear down
	// this one (review I).
	select {
	case <-s.reconnect:
	default:
	}
	if a.goaway {
		// ...but one this attachment's own GOAWAY queued before install stands (fix-check I).
		s.requestReconnect(ReconnectGoAway)
	}
	s.att = a
	s.gen++
	a.gen = s.gen
	s.stats.Carrier, s.stats.Early = a.c.Kind(), a.early
	s.noteCarrier(a) // recover-return-q (recover.go)
	if a.resumed {
		s.stats.Resumed++
	}
	flows := make([]flowHandle, 0, len(s.flows))
	for _, f := range s.flows {
		flows = append(flows, f)
	}
	s.mu.Unlock()
	s.cond.Broadcast()
	for _, f := range flows {
		f.reattach(a, a.resumed)
	}
	s.udp.attach(a)
	// readCapsules starts before install. An early offer belongs to this
	// attachment even when other connections are still being read.
	if a.fecOffered.Load() {
		s.udp.offerFEC(a)
	}
	if a.ready != nil {
		// The session's 200 and the verified handshake: flows requested on a while it was offered (pipeline.go) may
		// be read and send anything, and UDP waiting for it goes.
		close(a.ready)
	}
	return true
}

// current waits for an attachment newer than gen (0: any) and returns it.
func (s *Session) current(ctx context.Context, after uint64) (*attachment, error) {
	// The caller's context ends the wait too (review K): a tunnel open timeout or eviction frees a flow waiting
	// for an attachment while the session is detached.
	stop := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer stop()
	s.waiting.Add(1)
	defer s.waiting.Add(-1)
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.ctx.Err() == nil && ctx.Err() == nil && (s.att == nil || s.att.gen <= after) {
		if after == 0 && s.att == nil && s.pre != nil {
			return s.pre, nil // offered: its session request is on its way (pipeline.go)
		}
		s.cond.Wait()
	}
	if s.ctx.Err() != nil {
		return nil, ErrSessionEnded
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.att, nil
}

// run keeps the session attached: it supervises the attachment, and when it is lost attaches again, resuming the
// session and its flows when the server still has them.
func (s *Session) run(a *attachment) {
	for {
		reason := s.supervise(a)
		returned := s.takeReturned() // recover-return-q (recover.go): a Q attachment that replaced a
		if s.ctx.Err() != nil {
			if returned != nil {
				s.discard(returned)
			}
			return
		}
		if returned != nil {
			if reason == reconnectReturnQ || reason == ReconnectDeadPath { // T dies on the server's GOAWAY 3
				if !s.install(returned) { // install promotes it: its tickets count, T's no longer do
					a.kill()
					return
				}
				a.kill()
				a = returned
				continue
			}
			s.discard(returned) // a path change or a GOAWAY: attach as usual
		}
		if reason == ReconnectPathChange {
			s.forgetQUIC() // a new network has not shown that QUIC works
		}
		detached := false
		if reason == ReconnectDeadPath && s.keeps(a) {
			// recover-keep (recover.go): the silent connection stays the session's while another is attached.
			next, ok := s.standby(a)
			if !ok {
				return
			}
			if next != nil {
				a = next
				continue
			}
			detached = true // a died meanwhile and nothing replaced it: attach as usual
		}
		if !detached {
			s.mu.Lock()
			s.att = nil
			s.stats.Carrier = 0
			s.stats.Reconnections++
			s.mu.Unlock()
			s.udp.detach()
		}
		// The old connection is not closed yet: a clean close ends the session on the server (spec §8.2), which
		// would leave nothing to resume. It stays until the new attachment is installed (the server then closes
		// it with GOAWAY 3), or dies by itself; only a refused session ends it here.
		old := a
		// The backoff covers the whole cycle, not only failed attaches (R3 MAJOR): an attachment that dies before
		// it proved the path (a middlebox killing the flow after the 200, a GOAWAY on every login, DPI tearing down
		// after N bytes) is followed by a wait, so a path that lets the login through and then kills it never turns
		// into a login per RTT. A proven attachment starts the backoff over; a path change skips it (rate-limited).
		if reason == ReconnectGoAway {
			// The server ended the session (GOAWAY 0 or 4): nothing to resume, so the old connection closes now, as
			// the server expects (it closes it itself about 1 s after the GOAWAY).
			old.kill()
		}
		if wait := time.Duration(a.retryAfter.Load()); reason == ReconnectGoAway && wait > 0 && !s.sleepUnlessPathChange(wait) {
			old.kill()
			return
		}
		bypass := s.takePathBypass()
		if a.proven(s.cfg.Now()) {
			s.resetBackoff()
		} else if !bypass && !s.backoff() {
			old.kill()
			return
		}
		for {
			next, err := s.attach(s.ctx, false, nil)
			if err == nil {
				if !s.install(next) {
					old.kill()
					return
				}
				old.kill()
				a = next
				break
			}
			if errors.Is(err, ErrRefused) {
				old.kill()
				s.end(err) // a refused login resumes nothing: the engine reports it and reconnects or stops
				return
			}
			if !s.backoff() {
				old.kill()
				return
			}
		}
	}
}

// Re-attach backoff (R3): a fast-failing path (RST, ICMP, a quick refusal, or a login that succeeds and then dies)
// must not turn into a burst of handshakes, which DESIGN20 §4 warns several censors key on: 0.5 s doubling to 30 s,
// each ×U[0.75, 1.25]. Only an attachment that lived healthyAfter starts it over (R3: traffic carried for a while
// proves nothing, since a rule that kills the flow after N seconds would reset it every time); so does a
// Reconnect for a path change, at most once per pathResetEvery, which also ends the current wait at once.
var (
	retryBase      = 500 * time.Millisecond
	retryMax       = 30 * time.Second
	healthyAfter   = 30 * time.Second // an attachment that lived this long proved the path
	pathResetEvery = 10 * time.Second
)

// nextBackoff returns the next re-attach delay and doubles the one after it.
func (s *Session) nextBackoff() time.Duration {
	s.mu.Lock()
	d := s.retry
	if d == 0 {
		d = retryBase
		s.retrySince = s.cfg.Now()
	}
	s.retry = min(2*d, retryMax)
	since := s.retrySince
	s.mu.Unlock()
	d = s.retryCap(d, since) // recover-retry (recover.go); d unchanged without it
	return time.Duration(float64(d) * (0.75 + 0.5*randomFraction()))
}

// takePathBypass reports (once) whether a path change asked for the next re-attach to skip the backoff.
func (s *Session) takePathBypass() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.pathBypass
	s.pathBypass = false
	if b {
		select { // its wake-up is used up too
		case <-s.pathChanged:
		default:
		}
	}
	return b
}

// backoff waits the next re-attach delay; false when the session ended.
func (s *Session) backoff() bool {
	d := s.nextBackoff()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-timer.C:
		return true
	case <-s.pathChanged:
		s.takePathBypass() // this path change is used up: the next death waits again
		return true
	}
}

func (s *Session) resetBackoff() {
	s.mu.Lock()
	s.retry = 0
	s.mu.Unlock()
}

// pathChange starts the backoff over for a path change, at most once per pathResetEvery (an engine reporting a
// flurry of changes gets the backoff after the first); false when rate-limited.
func (s *Session) pathChange() bool {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pathReset.IsZero() && now.Sub(s.pathReset) < pathResetEvery {
		return false
	}
	s.pathReset, s.retry, s.pathBypass = now, 0, true
	return true
}

func randomFraction() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<30))
	if err != nil {
		return 0.5
	}
	return float64(n.Int64()) / (1 << 30)
}

// maxRetryAfter caps GOAWAY 4's retry_after.
const maxRetryAfter = 5 * time.Minute

// retryAfterDelay is a retry_after in milliseconds as a wait, at most maxRetryAfter (compared before multiplying:
// a varint up to 2^62 ms overflows a Duration).
func retryAfterDelay(ms uint64) time.Duration {
	if ms >= uint64(maxRetryAfter/time.Millisecond) {
		return maxRetryAfter
	}
	return time.Duration(ms) * time.Millisecond
}

// sleepUnlessPathChange waits d, or less when a path change comes (the new path is not the server's maintenance
// window's business; its bypass stays for takePathBypass). False when the session ended.
func (s *Session) sleepUnlessPathChange(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-t.C:
	case <-s.pathChanged:
	}
	return true
}

// readCapsules reads the server's capsules until the session stream ends.
func (s *Session) readCapsules(a *attachment) {
	defer a.kill()
	capsules := rome.NewCapsuleReader(a.ctrl)
	for {
		typ, value, err := capsules.Next()
		if err != nil {
			return
		}
		// Anything received on the session stream proves the path (R3: on carrier T a PONG can wait behind a
		// bloated upload queue; the server's FLOW_ACKs and other capsules keep coming meanwhile).
		a.pong.Store(s.cfg.Now().UnixNano())
		switch typ {
		case rome.CapsuleSettings:
			set, err := rome.ParseSettings(value)
			if err != nil {
				return // malformed known capsule: the session ends (spec §5.5)
			}
			a.windowLimit.Store(streamWindowLimit(set))
			a.settingsSeen.Store(true)
			s.ticketMu.Lock()
			if a.provisional {
				a.heldSet = &set
			} else if s.ticketEpoch == a.ticketEpoch {
				s.tickets.Remember(set, a.c.ServerH3Settings())
			}
			s.ticketMu.Unlock()
			if set.Get(rome.SettingUDPFEC, 0) == 1 {
				a.fecOffered.Store(true)
				s.udp.offerFEC(a)
			}
		case rome.CapsuleTicket:
			t, err := rome.ParseTicket(value)
			if err != nil {
				return
			}
			s.ticketMu.Lock()
			if a.provisional {
				a.heldTickets = append(a.heldTickets, t)
			} else if s.ticketEpoch == a.ticketEpoch {
				s.tickets.Put(t)
				a.ticketAt.Store(s.cfg.Now().UnixNano()) // returnToQ waits for it (recover.go, awaitTicket)
			}
			s.ticketMu.Unlock()
		case rome.CapsulePong:
			a.pong.Store(s.cfg.Now().UnixNano())
		case rome.CapsuleFlowAck:
			acks, err := rome.ParseFlowAcks(value)
			if err != nil {
				return
			}
			type flowAck struct {
				f        flowHandle
				received uint64
			}
			var due []flowAck
			s.mu.Lock()
			for _, ack := range acks {
				if f := s.flows[ack.FlowID]; f != nil {
					due = append(due, flowAck{f, ack.Received})
				}
			}
			s.mu.Unlock()
			for _, d := range due { // outside s.mu: an ack can finish a flow, which removes it (review O)
				d.f.acked(d.received)
			}
		case rome.CapsuleGoAway:
			reason, retry, err := rome.ParseGoAway(value)
			if err != nil {
				return
			}
			switch reason {
			case rome.GoAwayDisabled, rome.GoAwayQuota:
				s.end(fmt.Errorf("%w: GOAWAY %d", ErrRefused, reason))
				return
			case rome.GoAwayReplaced:
				// A resumed session replaced this connection's: this one is the old one.
				return
			case rome.GoAwayMaintenance:
				// Capped: a server's (or a forger's) retry_after must not park the client for days.
				a.retryAfter.Store(int64(retryAfterDelay(retry)))
				a.requestReconnect(ReconnectGoAway)
			default:
				a.requestReconnect(ReconnectGoAway)
			}
		case rome.CapsuleUDPStatus, rome.CapsuleUDPClose:
			s.udp.capsule(a, typ, value)
		case rome.CapsuleDatagram:
			if id, payload, err := rome.ParseDatagramPayload(value); err == nil {
				s.udp.datagram(a, id, payload)
			}
		}
	}
}

func (s *Session) readDatagrams(a *attachment) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go func() {
		defer crash.Guard("romeclient.readDatagrams.cancel")
		select {
		case <-a.dead:
		case <-ctx.Done():
		}
		cancel()
	}()
	for {
		b, err := a.ctrl.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if id, payload, err := rome.ParseDatagramPayload(b); err == nil {
			s.udp.datagram(a, id, payload)
		}
	}
}

// Keepalive (spec §5.5): with no flow active a ROME_PADDING capsule of random length after a random 10–20 s of
// silence; while a flow is active a ROME_PING every second, and the path counts as dead after 3 s without a PONG.
const (
	tick      = 250 * time.Millisecond // flow acknowledgements (spec §6.5)
	deadAfter = 3 * time.Second        // a ROME_PING every 0.5 to 1.5 s while flows are active (pingGap, recover.go)
)

// supervise watches a until it dies or a reconnect is requested, and returns why.
//
// Its clock is the 250 ms grid of the ticker it had (idletick.Grid): acknowledgements, pings and the keepalive leave
// at the same ticks. With quiet timers (quiet.go, an experiment) it does not wake for the ticks of an idle session:
// with no flow, no recent UDP and no check out, the only tick that has work is the keepalive's, and it arms that
// one alone; a new flow, a UDP send or a check brings back the next tick.
func (s *Session) supervise(a *attachment) ReconnectReason {
	grid := idletick.NewGrid(tick, &superviseFires)
	defer grid.Stop()
	idleUntil := s.cfg.Now().Add(s.idleSilence())
	var pingID, ticks uint64
	wasActive := false
	pings := pinger{gap: s.pingDraw}
	var checkSince time.Time               // a Check's PING is out: the path is dead without a PONG within deadAfter
	returned, stopReturn := s.returnToQ(a) // recover-return-q (recover.go): nil without it
	defer stopReturn()
	quiet := exp.On(expQuiet)
	defer s.supParked.Store(false)
	for {
		select {
		case <-s.ctx.Done():
			return 0
		case <-returned:
			return reconnectReturnQ
		case <-a.dead:
			return ReconnectDeadPath
		case <-a.c.Done():
			return ReconnectDeadPath
		case r := <-s.reconnect:
			return r
		case <-s.check:
			now := s.cfg.Now()
			if checkSince.IsZero() {
				checkSince = now
				pingID++
				a.post(rome.AppendPing(nil, rome.CapsulePing, pingID, randomPadding(16)))
			}
			if s.supParked.CompareAndSwap(true, false) {
				grid.Next() // the PONG is judged at the ticks
			}
			continue
		case <-s.supWake:
			if s.supParked.CompareAndSwap(true, false) {
				grid.Next()
			}
			continue
		case <-grid.C():
			grid.Fired()
		}
		s.supParked.Store(false)
		now := s.cfg.Now()
		if !checkSince.IsZero() {
			if time.Unix(0, a.pong.Load()).After(checkSince) {
				checkSince = time.Time{}
			} else if now.Sub(checkSince) > deadAfter {
				return ReconnectWake
			}
		}
		s.sendAcks(a)
		ticks++
		if s.active() {
			if !wasActive {
				a.pong.Store(now.UnixNano()) // count from when the flow became active
			}
			wasActive = true
			if now.Sub(time.Unix(0, a.pong.Load())) > deadAfter {
				return ReconnectDeadPath
			}
			if pings.due(now, a.life()) {
				pingID++
				a.post(rome.AppendPing(nil, rome.CapsulePing, pingID, randomPadding(16)))
			}
			grid.Next()
			continue
		}
		wasActive = false
		if now.After(idleUntil) {
			a.post(rome.AppendCapsule(nil, rome.CapsulePadding, randomPadding(64)))
			idleUntil = now.Add(s.idleSilence())
		}
		if !quiet || !checkSince.IsZero() {
			grid.Next()
			continue
		}
		// Idle: the next tick with work is the first one after idleUntil. Parked is set before the session is asked
		// again, so a flow or a UDP payload that arrives meanwhile either is seen here or finds the flag and wakes us.
		s.supParked.Store(true)
		if s.active() {
			s.supParked.Store(false)
			grid.Next()
			continue
		}
		grid.After(time.Now().Add(idleUntil.Sub(now)))
	}
}

// udpActiveWindow: a UDP payload sent this recently makes the session active (pings and the dead-path rule), so a
// UDP-only session (QUIC browsing, calls, video) is watched as a TCP one is (R3).
const udpActiveWindow = time.Second

func (s *Session) active() bool {
	if u, ok := s.udp.(interface{ lastSend() time.Time }); ok && s.cfg.Now().Sub(u.lastSend()) < udpActiveWindow {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.flows {
		if f.active() {
			return true
		}
	}
	return false
}

func idleKeepalive() time.Duration { return 10*time.Second + randomDuration(10*time.Second) }

// idleSilence draws the silence before the next idle keepalive (silence: the schedule's golden test fixes the draws).
func (s *Session) idleSilence() time.Duration {
	if s.silence != nil {
		return s.silence()
	}
	return idleKeepalive()
}

func randomDuration(max time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return max / 2
	}
	return time.Duration(n.Int64())
}

func randomPadding(max int) []byte {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)+1))
	if err != nil {
		return nil
	}
	b := make([]byte, n.Int64())
	_, _ = rand.Read(b)
	return b
}

// Remember a GOAWAY that precedes install, but only wake the supervisor
// for this connection. Serialize with install's drain of queued requests.
func (a *attachment) requestReconnect(r ReconnectReason) {
	s := a.s
	s.mu.Lock()
	defer s.mu.Unlock()
	a.goaway = true
	if s.att == a {
		s.requestReconnect(r)
	}
}

// requestReconnect asks run to move to a new connection.
func (s *Session) requestReconnect(r ReconnectReason) {
	select {
	case s.reconnect <- r:
	default:
	}
}

// Check verifies the path on request (the engine's wake check): a ROME_PING now, and a reconnect when no PONG comes
// within 3 s. It never blocks.
func (s *Session) Check() {
	select {
	case s.check <- struct{}{}:
	default:
	}
}

// Reconnect moves the session to a new connection (spec §8.2): the engine's path change, wake and dead-path checks.
func (s *Session) Reconnect(reason ReconnectReason) {
	if reason == ReconnectPathChange && s.pathChange() {
		select {
		case s.pathChanged <- struct{}{}:
		default:
		}
	}
	s.requestReconnect(reason)
}

// OpenUDP returns a UDP session for one local socket (D1).
func (s *Session) OpenUDP() (tunnel.UDPSession, error) { return s.udp.open() }

// Done is closed when the session ended for good: refused, GOAWAY 1 or 2, or Close.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err returns why the session ended (nil while it runs or after Close).
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Stats returns the session's counters.
func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.UDP = s.udp.counters()
	st.ActiveFlows = 0
	for _, f := range s.flows {
		if f.active() {
			st.ActiveFlows++
		}
	}
	return st
}

// Close ends the session (the session stream closes: the server ends its flows).
func (s *Session) Close() error {
	s.end(nil)
	return nil
}

// closeGrace bounds how long Close waits for the server to end the session stream.
const closeGrace = 500 * time.Millisecond

// endHook runs in end between taking the attachment and cancelling the session (a test seam; nil otherwise).
var endHook func()

func (s *Session) end(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.err = err
		s.ended = true // install refuses from here on, before the cancel below (fix-check G)
		a := s.att
		s.att = nil
		if p := s.pre; p != nil {
			s.pre = nil
			defer p.kill() // an offered attachment (pipeline.go) ends with the session
		}
		flows := make([]flowHandle, 0, len(s.flows))
		for _, f := range s.flows {
			flows = append(flows, f)
		}
		s.mu.Unlock()
		if endHook != nil {
			endHook()
		}
		// A flow parked for a resume would otherwise wait for good (R3): every flow ends with the session.
		for _, f := range flows {
			f.abort(ErrSessionEnded)
		}
		s.cancel()
		s.dropSpare() // a kept Q connection (recover.go, cold-keep-q) ends with the session
		s.cond.Broadcast()
		s.udp.close()
		if a != nil {
			// A clean close ends the session on the server (spec §8.2): the session stream's FIN, then the
			// server's. Killing the connection at once could reach the server first, which then keeps the session
			// for its resume grace, counted against the user's sessions (a 429 on the next start). Close waits for
			// the server's end of the stream (readCapsules then kills a), at most closeGrace; an end from
			// readCapsules itself (GOAWAY) does not wait.
			// The FIN goes after any control write in progress (the stream is not safe for both at once), off this
			// goroutine: a write blocked on a dead path must not hold Close past closeGrace (kill ends it).
			go func() {
				a.wmu.Lock()
				defer a.wmu.Unlock()
				_ = a.ctrl.CloseWrite()
			}()
			if err == nil {
				t := time.NewTimer(closeGrace)
				select {
				case <-a.dead:
				case <-a.c.Done():
				case <-t.C:
				}
				t.Stop()
			}
			a.kill()
		}
		close(s.done)
	})
}

// attachment is one connection with its session stream.
type attachment struct {
	s          *Session
	c          Carrier
	ctrl       Stream
	auth       string
	resumed    bool
	early      bool
	gen        uint64
	fecOffered atomic.Bool
	goaway     bool         // s.mu: this attachment received a GOAWAY asking for reconnect
	retryAfter atomic.Int64 // GOAWAY 4's retry_after (ns): written by readCapsules, read by run
	wmu        sync.Mutex   // session stream writes
	ctrlq      chan []byte  // control capsules for writeControl (post)
	dead       chan struct{}
	once       sync.Once

	ticketEpoch uint64 // under Session.ticketMu: set at attach, or at promote for a provisional one
	// provisional: a return try's attachment that is not installed yet (recover.go). It has no ticket epoch; the
	// tickets and settings it is sent are held here and stored by promote. Under Session.ticketMu.
	provisional  bool
	heldTickets  []rome.TicketCapsule
	heldSet      *rome.Settings
	windowLimit  atomic.Uint64 // stream window limit under this connection's RESUME_BUFFER
	settingsSeen atomic.Bool

	// ready, of an attachment offered before its session request was answered (pipeline.go; nil otherwise), closes
	// when it is installed: the request was answered 200 and the handshake is verified. Flow requests go on it
	// meanwhile; with hold (its request went in 0-RTT) only with what is safe to send twice. refused: it was given
	// up before it was installed.
	ready     chan struct{}
	hold      bool
	wantNew   bool // its session request asked for a new session (rome-resume: ?0)
	refused   atomic.Bool
	pong      atomic.Int64 // unix nanoseconds of the last PONG (or of the attach)
	ticketAt  atomic.Int64 // unix nanoseconds of the first ROME_TICKET stored from this attachment; 0 before
	installed atomic.Int64 // unix nanoseconds of the install; 0 before
}

// proven reports whether a proved its path: it lived healthyAfter.
func (a *attachment) proven(now time.Time) bool {
	inst := a.installed.Load()
	return inst != 0 && now.Sub(time.Unix(0, inst)) >= healthyAfter
}

func (a *attachment) kill() {
	a.once.Do(func() {
		close(a.dead)
		_ = a.c.Close()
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

// ctrlQueue bounds the control capsules supervise has queued for the session stream.
const ctrlQueue = 64

// post queues a control capsule (FLOW_ACK, PING, PADDING) for writeControl and never blocks (review B): a write
// stuck on a full TCP buffer or a blackholed path must not hold supervise, which watches the dead-path rule,
// Reconnect and Check. A full queue drops the capsule: acks are cumulative, and pings and padding can be lost.
func (a *attachment) post(b []byte) bool {
	if a.isDead() {
		return false
	}
	select {
	case a.ctrlq <- b:
		return true
	default:
		return false
	}
}

// writeControl writes the posted capsules until a dies (killing the connection ends a blocked write).
func (a *attachment) writeControl() {
	for {
		select {
		case <-a.dead:
			return
		case <-a.c.Done():
			return
		case b := <-a.ctrlq:
			if a.sendRaw(b) != nil {
				return
			}
		}
	}
}

func (a *attachment) sendRaw(b []byte) error {
	a.wmu.Lock()
	defer a.wmu.Unlock()
	if a.isDead() {
		return errDetached
	}
	_, err := a.ctrl.Write(b)
	return err
}

// Attachment's methods (contract.go).
func (a *attachment) Kind() CarrierKind { return a.c.Kind() }

func (a *attachment) SendCapsule(typ uint64, value []byte) error {
	select {
	case a.ctrlq <- rome.AppendCapsule(nil, typ, value):
		return nil
	case <-a.dead:
	case <-a.c.Done():
	}
	return errDetached
}

func (a *attachment) PostCapsules(cs []Capsule) bool {
	var b []byte
	for _, c := range cs {
		b = rome.AppendCapsule(b, c.Type, c.Value)
	}
	return len(b) == 0 || a.post(b)
}

func (a *attachment) SendDatagram(payload []byte) error {
	if a.c.Kind() != CarrierQ {
		return ErrNoDatagrams
	}
	if a.isDead() {
		return errDetached
	}
	return a.ctrl.SendDatagram(payload)
}

func (a *attachment) MaxDatagramPayload() int { return a.ctrl.MaxDatagramPayload() }

// NextFlowID returns the session's next flow ID, or 0 once the IDs are spent: flow IDs are never reused and those
// above rome.MaxFlowID are reserved (spec §6.1), so the session ends there and the engine starts a new one.
func (a *attachment) NextFlowID() uint64 {
	id := a.s.nextFlow.Add(1)
	if id > rome.MaxFlowID {
		// Off the caller's goroutine: callers hold their own locks (the UDP mux's), which ending the session takes.
		go a.s.end(errFlowIDsSpent)
		return 0
	}
	return id
}

var errFlowIDsSpent = errors.New("romeclient: the session's flow IDs are spent")

func (a *attachment) Resumed() bool { return a.resumed }

var _ Attachment = (*attachment)(nil)
