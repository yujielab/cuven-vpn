package cuventransport

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/rome/flowcopy"
	"github.com/yujielab/cuven-vpn/core/rome/sched"
)

// RomeOptions configures the Cuven Rome server of an HTTPS relay (docs/protocol/ROME-v1.md, DESIGN20). Rome shares
// the relay's ports, certificate, website, persona and admission control with Cuven Solomon.
type RomeOptions struct {
	// UsersFile is the users file (rome_users.go); ReloadUsers reads it again.
	UsersFile string
	// Exit4 and Exit6 are the source addresses of flows (entrance and exit separation, §10.2); invalid: the
	// system's choice.
	Exit4, Exit6 netip.Addr
	// AllowSMTP lets flows reach TCP port 25.
	AllowSMTP bool
	// TurboMaxRate is the highest turbo downlink rate in bytes per second; 0 offers no turbo (§9.2).
	TurboMaxRate uint64
	// ResumeGrace is how long a lost session is kept for resumption (§8.2); 0 keeps none. At most 120 s.
	ResumeGrace time.Duration
	// ResumeBuffer is the bytes per flow and direction kept for resumption; 0 selects romeDefaultResumeBuffer.
	ResumeBuffer int
	// ResumeSessionBuffer bounds the resume buffers of one session's flows together, ResumeTotalBuffer those of all
	// sessions; 0 selects romeDefaultSessionBuffer and, for the total, an eighth of the host's memory (romeTotalBufferFor). A flow that would go over a bound while
	// its connection lives stops being resumable and keeps its speed; a detached flow stops reading its destination.
	ResumeSessionBuffer, ResumeTotalBuffer int
	// QUICSender is the sender of Rome's carrier Q connections in default mode: "bbrq" (BBRv1 whose PROBE_RTT keeps
	// 0.75 of the BDP in flight, as QUICHE's does; quic-go patch 29), "bbr1" (the fork's BBRv1 as ported from
	// Hysteria 2, whose default it is), "newreno" or "losstol" (romecc's loss-tolerant bbrq, built in); "" selects losstol. Cuven Solomon's connections keep the relay's
	// -quic-cc.
	QUICSender string
	// finishLinger is how long a finished flow waits for its last ROME_FLOW_ACK while its connection lives; zero
	// selects romeFinishLinger (tests only).
	finishLinger time.Duration
	// resumeMinWait is the least time a resumed session waits for its flows to be re-requested; zero selects
	// romeResumeMinWait (tests only).
	resumeMinWait time.Duration
	// idlePadEvery is the range of the wait between idle-padding checks; zero selects romeIdlePadEvery (tests only).
	idlePadEvery [2]time.Duration
	// EarlyData accepts type 2 authorization in 0-RTT data (§8.3). The QUIC listener must allow 0-RTT.
	EarlyData bool
	// MaxSessions bounds the sessions of all users; 0 selects 4096.
	MaxSessions int
	// Resolver resolves destination names; nil uses the system's.
	Resolver *net.Resolver
	// AllowPrivate lets flows reach loopback and private addresses: tests only.
	AllowPrivate bool
	// setSender, set by tests only, replaces romeSetSender for this server's connections: a per-server hook, so a
	// test's override never races another test's server goroutines (hs: TestRomeDefaultSender under -race).
	setSender func(*quic.Conn, congestion.Controller) error
}

const (
	romeProtocol          = "rome" // :protocol of the carrier Q session request
	romeDefaultMaxSession = 4096
	romeTicketLifetime    = 7 * 24 * time.Hour
	romeSessionWait       = 10 * time.Second // a session request must follow the first verified request
	romeDialTimeout       = 10 * time.Second
	romeLookupTimeout     = 5 * time.Second
	romeMaxResumeGrace    = 120 * time.Second
	// Resume buffers (§6.5): per flow, per session, and for the whole server.
	romeDefaultResumeBuffer  = 8 << 20
	romeDefaultSessionBuffer = 8 << 20 // built in from the final row (relaycost: peak memory under HY2's)
	romeDefaultTotalBuffer   = 256 << 20
	romeMinTotalBuffer       = 16 << 20
	// romeLimitsRetrySpreadMS bounds the random retry_after of the ROME_GOAWAY (maintenance) that ends a session
	// whose user's limits a reload changed.
	romeLimitsRetrySpreadMS = 5000
	// romeFinishLinger is how long a finished flow keeps its buffer for a last ROME_FLOW_ACK that does not come, while
	// its connection lives: longer than the QUIC idle timeout, so that a connection that stopped working meanwhile is
	// detected (and the flow detached, kept for a resume) before the buffer goes.
	romeFinishLinger    = 35 * time.Second
	romeUsedTicketLimit = 1 << 20
	// Receive windows of a Rome-authorized QUIC connection (allowStreamWindowIncrease, growWindow).
	romeStreamWindow     = 8 << 20
	romeConnectionWindow = 16 << 20
	// HTTP/2 concurrent streams with Rome on: the persona reference's value, and room for a session's flows.
	romeH2MaxStreams = 250
)

// RomeServer is the Rome server. It is safe for concurrent use.
type RomeServer struct {
	opts RomeOptions
	// replaced counts the ROME_GOAWAYs with reason 3 handed to a connection whose session moved to another
	// (Replaced; an operator's and the tests' counter).
	replaced atomic.Uint64
	// keyMu guards keyEpoch, the last keySince a reload gave (ApplyUsers): each later one is at least a second on.
	keyMu    sync.Mutex
	keyEpoch time.Time
	users    atomic.Pointer[romeUsers]
	tickets  *rome.TicketSealer
	used     *rome.UsedTickets
	egress   *romeEgress
	now      func() time.Time
	bbr      bool        // the relay's default controller is BBRv1 (-quic-cc)
	budget   *romeBudget // resume buffers of all sessions

	mu       sync.Mutex
	sessions map[[16]byte]*romeSession
	perUser  map[rome.KeyID]int
}

// NewRomeServer loads the users file and returns the server.
func NewRomeServer(opts RomeOptions) (*RomeServer, error) {
	if opts.ResumeGrace < 0 || opts.ResumeGrace > romeMaxResumeGrace {
		return nil, errors.New("Rome resume grace must be between 0 and 120 s")
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = romeDefaultMaxSession
	}
	if opts.ResumeBuffer <= 0 {
		opts.ResumeBuffer = romeDefaultResumeBuffer
	}
	if opts.ResumeSessionBuffer <= 0 {
		opts.ResumeSessionBuffer = romeDefaultSessionBuffer
	}
	if opts.ResumeTotalBuffer <= 0 {
		opts.ResumeTotalBuffer = romeTotalBufferFor(debug.SetMemoryLimit(-1), hostMemory(os.ReadFile),
			opts.ResumeSessionBuffer)
	}
	if opts.ResumeSessionBuffer < opts.ResumeBuffer || opts.ResumeTotalBuffer < opts.ResumeSessionBuffer {
		return nil, errors.New("Rome resume buffers must grow from flow to session to server")
	}
	if opts.QUICSender == "" {
		opts.QUICSender = romecc.LossTol
	} else if !romecc.Valid(opts.QUICSender) {
		return nil, errors.New("Rome QUIC sender must be " + romecc.Names)
	}
	if opts.finishLinger <= 0 {
		opts.finishLinger = romeFinishLinger
	}
	if opts.resumeMinWait <= 0 {
		opts.resumeMinWait = romeResumeMinWait
	}
	if opts.idlePadEvery[1] <= opts.idlePadEvery[0] {
		opts.idlePadEvery = romeIdlePadEvery
	}
	if opts.Exit4.IsValid() && !opts.Exit4.Is4() || opts.Exit6.IsValid() && (!opts.Exit6.Is6() || opts.Exit6.Is4In6()) {
		return nil, errors.New("Rome exit addresses must be one IPv4 and one IPv6 address")
	}
	var own *egressPolicy
	if !opts.AllowPrivate {
		// The host's addresses are read now, so a relay that cannot read them does not start; flows read them again
		// at most once a minute (egressPolicy.isOwn) and fail closed if that stops working.
		if _, err := HostAddresses(); err != nil {
			return nil, fmt.Errorf("Rome: %w", err)
		}
		own = &egressPolicy{ownFunc: HostAddresses}
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	s := &RomeServer{
		opts:     opts,
		tickets:  rome.NewTicketSealer(nil),
		used:     rome.NewUsedTickets(romeUsedTicketLimit, nil),
		now:      time.Now,
		sessions: map[[16]byte]*romeSession{},
		perUser:  map[rome.KeyID]int{},
		budget:   &romeBudget{limit: int64(opts.ResumeTotalBuffer)},
		egress: &romeEgress{exit4: opts.Exit4, exit6: opts.Exit6, allowSMTP: opts.AllowSMTP,
			allowPrivate: opts.AllowPrivate, own: own, resolver: resolver,
			dialTimeout: romeDialTimeout, lookupWait: romeLookupTimeout},
	}
	if _, err := s.ReloadUsers(); err != nil {
		return nil, err
	}
	return s, nil
}

// RomeUsers is a users file that LoadUsers read and ApplyUsers puts in use.
type RomeUsers struct{ users *romeUsers }

// Len returns the number of users.
func (u *RomeUsers) Len() int { return len(u.users.byID) }

// LoadUsers reads and parses the users file without putting it in use. It returns the SHA-256 of the file's contents
// in lowercase hex, or "-" when the file could not be read, also on error; errors of reading it wrap
// ErrRomeUsersUnreadable.
func (s *RomeServer) LoadUsers() (*RomeUsers, string, error) {
	users, digest, err := loadRomeUsers(s.opts.UsersFile)
	if err != nil {
		return nil, digest, err
	}
	return &RomeUsers{users: users}, digest, nil
}

// ApplyUsers puts loaded users in use and returns their number. Sessions of users that were removed or disabled, or
// whose public key or limits changed, end within romeGoAwayWait (after their ROME_GOAWAY, or without it when the client does
// not read), and their tickets stop working.
func (s *RomeServer) ApplyUsers(loaded *RomeUsers) int {
	users := loaded.users
	old := s.users.Load()
	// keySince is strictly increasing in whole seconds, the unit tickets carry: a ticket of a key replaced again
	// within the second (issued at the earlier keySince + 1 s by issueTicket) is refused by the next one.
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	since := s.now()
	if !s.keyEpoch.IsZero() && since.Unix() <= s.keyEpoch.Unix() {
		since = time.Unix(s.keyEpoch.Unix()+1, 0)
	}
	changed := false
	for id, u := range users.byID {
		prev := old.lookup(id)
		if prev != nil && prev.rate == u.rate {
			u.limiter = prev.limiter
		} else {
			u.limiter = newByteLimiter(u.rate)
		}
		switch {
		case prev != nil && prev.public.Equal(u.public):
			u.keySince = prev.keySince
		case old != nil:
			u.keySince = since // a new user, or a new key: tickets issued until now are refused
			changed = true
		}
	}
	if changed {
		s.keyEpoch = since
	}
	s.users.Store(users)
	type ending struct {
		sess         *romeSession
		reason       uint64
		retryAfterMS uint64
	}
	var ended []ending
	s.mu.Lock()
	for _, sess := range s.sessions {
		switch u := users.lookup(sess.user.id); {
		case u == nil || u.disabled || !u.public.Equal(sess.user.public):
			// Final for the client (§5): the user is gone, paused or has a new key.
			ended = append(ended, ending{sess: sess, reason: rome.GoAwayDisabled})
		case !u.sameLimits(sess.user):
			// A session holds its user's limits from its start: it ends, and the client logs in again with its ticket
			// after retry_after under the new limits. The wait is spread so that a reload changing many users' limits
			// does not bring all their logins back in one round trip.
			ended = append(ended, ending{sess: sess, reason: rome.GoAwayMaintenance,
				retryAfterMS: uint64(mrand.Int64N(romeLimitsRetrySpreadMS + 1))})
		}
	}
	s.mu.Unlock()
	for _, e := range ended {
		// Not on this goroutine: a client that does not read its session stream would hold the write, and with it
		// this reload (SIGHUP's, which also applies Solomon's key changes) and the session it ends. The GOAWAY gets
		// romeGoAwayWait; closing the session ends a write still blocked.
		go func() {
			deadline := time.After(romeGoAwayWait)
			sent := make(chan struct{})
			go func() {
				_ = e.sess.sendControl(rome.AppendGoAway(nil, e.reason, e.retryAfterMS))
				close(sent)
			}()
			select {
			case <-sent:
				// Closing the connection at once would drop the capsule still in its send buffer: the client gets
				// the rest of the wait to read it, and its own close ends the wait.
				select {
				case <-e.sess.connectionDone():
				case <-deadline:
				}
			case <-deadline:
			}
			e.sess.close()
		}()
	}
	return len(users.byID)
}

// ReloadUsers reads the users file again and puts it in use (LoadUsers, then ApplyUsers). On error the previous
// users stay.
func (s *RomeServer) ReloadUsers() (int, error) {
	loaded, _, err := s.LoadUsers()
	if err != nil {
		return 0, err
	}
	return s.ApplyUsers(loaded), nil
}

// UsersDigest returns the SHA-256 of the users file in use, in lowercase hex.
func (s *RomeServer) UsersDigest() string { return s.users.Load().digest }

// Users returns the number of users in the users file.
func (s *RomeServer) Users() int { return len(s.users.Load().byID) }

// Sessions returns the number of live sessions.
// Replaced returns how many connections were told, with ROME_GOAWAY 3, that their session moved to another one.
func (s *RomeServer) Replaced() uint64 { return s.replaced.Load() }

func (s *RomeServer) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

type romeCarrier byte

const (
	romeQ romeCarrier = 'q' // HTTP/3
	romeT romeCarrier = 't' // HTTP/2 over TLS over TCP
)

// romeConn is the Rome state of one connection: the authorization value verified on it and its session.
type romeConn struct {
	carrier romeCarrier
	quic    *quic.Conn // Carrier Q.
	slot    *https3Slot
	tcpSlot *tcpSlot
	netConn net.Conn // Carrier T: the TLS connection.

	mu      sync.Mutex
	value   string // The verified authorization value; "" until one verifies.
	session *romeSession
	resumed bool // The session came from a ticket's earlier connection (rome-resumed).
	// budget is the connection's credit for flow bytes sent ahead of bulk (core/rome/sched, carrier Q); nil with
	// the switch off and on carrier T.
	budget *sched.Budget
	// losses dates the connection's declared losses for the flow-start copies (core/rome/flowcopy; carrier Q).
	losses flowcopy.Watch
}

// flowCopy makes a new flow's response stream send its start in at most flowcopy.Copies more packets (one frame
// each, with the stream's first bytes sent by then: the 200, and the answer's first bytes when they follow within
// the spacing) when the flow is armed (flowcopy.Arm:
// flowcopy-relay, a completed handshake, and a loss this connection declared in the last flowcopy.Window, or the
// lab's flowcopy-always). Call it before the stream's first write (the 200).
func (rc *romeConn) flowCopy(str *http3.Stream) {
	if rc.carrier != romeQ || rc.quic == nil || str == nil {
		return
	}
	complete := false
	select {
	case <-rc.quic.HandshakeComplete():
		complete = true
	default:
	}
	if !flowcopy.Arm(exp.On(flowcopy.Relay), complete, exp.On(flowcopy.Always), &rc.losses,
		rc.quic.ConnectionStats().PacketsLost, time.Now()) {
		return
	}
	if q := str.QUICStream(); q != nil {
		q.SetRepeat(flowcopy.Below, FlowDupSpacing, flowcopy.Busy)
		q.SetRepeatCopies(flowcopy.Copies)
		q.SetRepeatWhole(true)
		flowcopy.RelayArmed.Add(1)
	}
}

// close ends the connection: an authorized connection is exempt from eviction, so it must not outlive its session.
func (c *romeConn) close() {
	switch {
	case c.quic != nil:
		_ = c.quic.CloseWithError(0, "")
	case c.netConn != nil:
		_ = c.netConn.Close()
	}
}

// quicConnKey is the request context key of the request's QUIC connection (serveHTTP3).
type quicConnKey struct{}

// romeConnOfSlot returns the Rome state of a QUIC connection, creating it.
func romeConnOfSlot(slot *https3Slot, conn *quic.Conn) *romeConn {
	if rc := slot.rome.Load(); rc != nil {
		return rc
	}
	rc := &romeConn{carrier: romeQ, slot: slot, quic: conn}
	if exp.On(sched.Switch) {
		rc.budget = sched.NewBudget()
	}
	if slot.rome.CompareAndSwap(nil, rc) {
		return rc
	}
	return slot.rome.Load()
}

// romeConnOfState returns the Rome state of a TLS connection on the TCP port, creating it.
func romeConnOfState(state *h2ConnState) *romeConn {
	if rc := state.rome.Load(); rc != nil {
		return rc
	}
	rc := &romeConn{carrier: romeT, tcpSlot: state.slot, netConn: state.conn}
	if state.rome.CompareAndSwap(nil, rc) {
		return rc
	}
	return state.rome.Load()
}

// serveH3 handles a Rome request on carrier Q and reports whether it did. A request that is not Rome, or does not
// carry a valid authorization value for its connection, is left to the caller, which answers as the website.
func (s *RomeServer) serveH3(w http.ResponseWriter, r *http.Request, slot *https3Slot) bool {
	if s == nil || slot == nil || r.Method != http.MethodConnect || !isBearer(r) {
		return false
	}
	session := r.Proto == romeProtocol
	if !session && r.Proto != "HTTP/3.0" {
		return false
	}
	conn, _ := r.Context().Value(quicConnKey{}).(*quic.Conn)
	if conn == nil {
		return false
	}
	rc := romeConnOfSlot(slot, conn)
	status := s.authorize(rc, r)
	switch {
	case status == 0:
		return false
	case status != http.StatusOK:
		w.Header().Set("Proxy-Status", rome.ProxyStatus(rome.ErrLimit))
		w.WriteHeader(status)
		return true
	case session:
		romeProbeOnHeard(conn) // probe-heard (rome_recover.go): admitted sessions only
		s.serveSession(w, r, rc)
	default:
		s.serveTCPFlow(w, r, rc)
	}
	return true
}

// serveH2 handles a Rome request on carrier T and reports whether it did.
func (s *RomeServer) serveH2(w http.ResponseWriter, r *http.Request) bool {
	if s == nil || r.Method != http.MethodConnect || r.ProtoMajor != 2 || !isBearer(r) {
		return false
	}
	state, _ := r.Context().Value(h2ConnKey{}).(*h2ConnState)
	if state == nil || state.conn == nil {
		return false
	}
	rc := romeConnOfState(state)
	status := s.authorize(rc, r)
	switch {
	case status == 0:
		return false
	case status != http.StatusOK:
		w.Header().Set("Proxy-Status", rome.ProxyStatus(rome.ErrLimit))
		w.WriteHeader(status)
		return true
	case r.Header.Get(rome.HeaderSession) == "?1":
		s.serveSession(w, r, rc)
	default:
		s.serveTCPFlow(w, r, rc)
	}
	return true
}

func isBearer(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") && r.TLS != nil
}

// authorize checks the request's authorization value: the connection's verified value, or one that verifies now
// (ROME-v1 §5.2). It returns 0 when the request is not Rome, http.StatusOK when it is authorized, and 429 or 503
// when it verified but the user or the server has no room for another session.
func (s *RomeServer) authorize(rc *romeConn, r *http.Request) int {
	value := r.Header.Get("Authorization")
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.value != "" {
		if subtle.ConstantTimeCompare([]byte(value), []byte(rc.value)) == 1 && rc.session != nil && !rc.session.closed() {
			return http.StatusOK
		}
		return 0
	}
	state := r.TLS
	early := rc.carrier == romeQ && !state.HandshakeComplete
	protocol := "h3"
	if rc.carrier == romeT {
		protocol = "h2"
	}
	// The key exchange is known from the ClientHello, so an early login is checked as a 1-RTT one is (§5.2 step 1),
	// before anything is dialed; confirmEarly checks again once the handshake completes.
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol || (early && !s.opts.EarlyData) ||
		state.CurveID != tls.X25519MLKEM768 {
		return 0
	}
	a, err := rome.ParseAuthorization(value)
	if err != nil {
		return 0
	}
	serverName := strings.ToLower(state.ServerName)
	export := state.ExportKeyingMaterial
	users := s.users.Load()
	var user *romeUser
	switch a.Type {
	case rome.AuthKey:
		if early {
			return 0 // no exporter before the handshake completes
		}
		user = users.lookup(a.KeyID)
		if user == nil || user.disabled || !rome.VerifyKey(&a, user.public, export, serverName) {
			return 0
		}
	case rome.AuthTicket:
		if early && !a.Early() {
			return 0
		}
		t, err := s.tickets.Open(a.Ticket)
		if err != nil {
			return 0
		}
		defer clear(t.Secret[:])
		user = users.lookup(t.KeyID)
		var tagExport rome.Exporter
		if !a.Early() {
			tagExport = export
		}
		// A ticket issued before the user's key changed (or before the user was added again) was the earlier key's:
		// refused, so a stolen key's holder cannot keep access by chaining tickets. Seconds, as a ticket carries them.
		if user == nil || user.disabled || (!user.keySince.IsZero() && t.Issued.Unix() <= user.keySince.Unix()) ||
			!rome.VerifyTicketTag(&a, t.Secret[:], tagExport, serverName) || !s.used.Use(t.ID, t.Expires) {
			return 0
		}
		if old := s.session(t.SessionID, user); old != nil {
			if r.Header.Get(rome.HeaderResume) == "?0" {
				old.close() // the client asked for a new session (§8.2)
			} else if old.resume(rc) {
				rc.value, rc.session, rc.resumed = value, old, true
				if early {
					go s.confirmEarly(rc, old)
				} else if !s.admit(rc) {
					old.close()
					return 0
				}
				return http.StatusOK
			}
		}
	default:
		return 0
	}
	session, status := s.newSession(user, rc)
	if session == nil {
		return status
	}
	rc.value, rc.session = value, session
	if early {
		go s.confirmEarly(rc, session)
	} else if !s.admit(rc) {
		session.close()
		return 0
	}
	return http.StatusOK
}

// admit marks the connection authorized in the relay's admission control.
func (s *RomeServer) admit(rc *romeConn) bool {
	switch rc.carrier {
	case romeQ:
		if rc.slot.promote != nil && !rc.slot.promote() {
			return false
		}
		if !rc.slot.authorize() {
			return false
		}
		rc.slot.romeWindows.Store(true)
		s.applySender(rc)
		s.armRomeResume(rc) // rome_startup.go: off by default
		return true
	default:
		return rc.tcpSlot == nil || rc.tcpSlot.authorize()
	}
}

// confirmEarly completes a session that began in 0-RTT data: once the handshake is done it admits the connection
// and checks the key exchange group, which must be X25519MLKEM768 as for every session; otherwise it ends both.
func (s *RomeServer) confirmEarly(rc *romeConn, session *romeSession) {
	select {
	case <-rc.quic.HandshakeComplete():
	case <-session.done:
		return
	}
	if rc.quic.ConnectionState().TLS.CurveID != tls.X25519MLKEM768 || !s.admit(rc) {
		session.close()
	}
}

// newSession starts a session for user on rc, within the user's and the server's limits. It returns nil and 429 or
// 503 when there is no room.
func (s *RomeServer) newSession(user *romeUser, rc *romeConn) (*romeSession, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The user was looked up before verification: a reload may have removed or disabled it, or changed its key, since.
	// ApplyUsers stores the users before it looks for their sessions under s.mu, so a session added here either sees
	// the new users or is found by that look.
	u := s.users.Load().lookup(user.id)
	if u == nil || u.disabled || !u.public.Equal(user.public) {
		return nil, 0
	}
	user = u // the current record: limits a racing reload changed, and keySince, are this one's
	if s.perUser[user.id] >= user.sessions {
		return nil, http.StatusTooManyRequests
	}
	if len(s.sessions) >= s.opts.MaxSessions {
		return nil, http.StatusServiceUnavailable
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, http.StatusServiceUnavailable
	}
	// The session request must follow (§5.4); without it the session ends.
	sess := newRomeSession(s, user, rc)
	sess.id = id
	s.sessions[id] = sess
	s.perUser[user.id]++
	return sess, http.StatusOK
}

// session returns a live session of user by ID, or nil.
func (s *RomeServer) session(id [16]byte, user *romeUser) *romeSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[id]
	if sess == nil || sess.user.id != user.id || sess.closed() || s.opts.ResumeGrace == 0 {
		return nil
	}
	return sess
}

// forget removes an ended session.
func (s *RomeServer) forget(sess *romeSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[sess.id] == sess {
		delete(s.sessions, sess.id)
		if s.perUser[sess.user.id]--; s.perUser[sess.user.id] <= 0 {
			delete(s.perUser, sess.user.id)
		}
	}
}

// issueTicket returns a ROME_TICKET capsule for a session.
func (s *RomeServer) issueTicket(sess *romeSession) ([]byte, error) {
	now := s.now()
	if ks := sess.user.keySince; !ks.IsZero() && now.Unix() <= ks.Unix() {
		// Tickets carry whole seconds and login refuses one issued in keySince's second (an earlier key's). A
		// session of the current key, started in that second, dates its ticket to the next second; an earlier
		// key's session holds that key's keySince, so this never helps its tickets.
		now = time.Unix(ks.Unix()+1, 0)
	}
	t := rome.Ticket{KeyID: sess.user.id, SessionID: sess.id, Issued: now, Expires: now.Add(romeTicketLifetime)}
	if _, err := rand.Read(t.ID[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(t.Secret[:]); err != nil {
		return nil, err
	}
	defer clear(t.Secret[:])
	sealed, err := s.tickets.Seal(&t)
	if err != nil {
		return nil, err
	}
	return rome.AppendTicket(nil, &rome.TicketCapsule{Secret: t.Secret, Lifetime: uint64(romeTicketLifetime / time.Second),
		Ticket: sealed}), nil
}

// settings returns the server's ROME_SETTINGS for a session's user.
func (s *RomeServer) settings(user *romeUser) rome.Settings {
	set := rome.Settings{
		rome.SettingMaxFlows:      uint64(user.flows),
		rome.SettingIdleTimeoutMS: rome.DefaultIdleTimeoutMS,
	}
	if turbo := min(s.opts.TurboMaxRate, user.turbo); turbo > 0 {
		set[rome.SettingTurboMaxRate] = turbo
	}
	if s.opts.EarlyData {
		set[rome.SettingEarlyData] = 1
	}
	if s.opts.ResumeGrace > 0 {
		set[rome.SettingResumeGraceMS] = uint64(s.opts.ResumeGrace / time.Millisecond)
		set[rome.SettingResumeBuffer] = uint64(s.opts.ResumeBuffer)
	}
	if romeFECOffered() {
		set[rome.SettingUDPFEC] = 1
	}
	return set
}

// romeContext returns a context that ends with the session or the parent.
func romeContext(parent context.Context, sess *romeSession) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		select {
		case <-sess.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// CutConnections closes the carrier connection of every live Rome session, as a lost path would end it, without
// ending the sessions: with ResumeGrace they wait for the client's resume (§8.2). For tests and the lab (a client's
// resume and reconnect paths); it reports how many connections it closed.
func (s *RomeServer) CutConnections() int {
	s.mu.Lock()
	sessions := make([]*romeSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	var conns []*romeConn
	for _, sess := range sessions {
		sess.mu.Lock()
		if sess.conn != nil && !sess.detached {
			conns = append(conns, sess.conn)
		}
		sess.mu.Unlock()
	}
	for _, c := range conns {
		c.close()
	}
	return len(conns)
}

// closeSessions ends every session, when the relay stops.
func (s *RomeServer) closeSessions() {
	s.mu.Lock()
	sessions := make([]*romeSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.close()
	}
}

// ResumeTotalBuffer returns the bytes all sessions together may keep for resumption, as sized at start.
func (s *RomeServer) ResumeTotalBuffer() int { return s.opts.ResumeTotalBuffer }

// romeTotalBufferFor is the default resume budget of all sessions for a GOMEMLIMIT (math.MaxInt64: unset) and a host
// memory (0: unknown), as the carrier window budget is sized (hostmem.go): a quarter of GOMEMLIMIT when one is set,
// else an eighth of the host's memory, at most romeDefaultTotalBuffer and at least romeMinTotalBuffer, and never below
// one session's bound (session), which the budget must hold.
func romeTotalBufferFor(goMemLimit int64, host uint64, session int) int {
	budget := uint64(romeDefaultTotalBuffer)
	switch {
	case goMemLimit > 0 && goMemLimit != math.MaxInt64:
		budget = min(budget, uint64(goMemLimit)/4)
	case host > 0:
		budget = min(budget, host/8)
	}
	return max(int(max(budget, romeMinTotalBuffer)), session)
}
