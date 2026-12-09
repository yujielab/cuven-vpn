package mobile

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/mobilerome"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Cuven Rome (ROME-CLIENT §8, H1): the gomobile surface the tunnel extension uses. Rome runs as Hysteria 2 did:
// core/tunnel's netstack over a romeclient.Session's relay (the proxy-engine path of Engine.Start).

// carrierRome is Stats' carrier while a Rome session runs.
const carrierRome = "rome"

// RomeLinkSummary is mobilerome.LinkSummary (the app calls that one, through CuvenEnroll). It decodes a ROME1: link
// and returns a JSON summary without any secret: {"name", "hosts" (count), "port", "sni" ("" when none), "pinned",
// "carriers" ("q", "t" or "qt")}. It returns an error for a malformed link.
func RomeLinkSummary(link string) (string, error) {
	quiet()
	return mobilerome.LinkSummary(link)
}

// dialRomeSession starts a Rome session (a seam for tests).
var dialRomeSession = func(ctx context.Context, cfg romeclient.Config) (*romeclient.Session, error) {
	s := romeclient.New(cfg)
	if err := s.Start(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// romeState is the engine's Rome state: the keychain import waiting for the next start, the ticket store of the
// link that started, and the running session.
type romeState struct {
	mu      sync.Mutex
	pending []byte
	store   romeclient.TicketStore
	link    string // the link store belongs to
	session atomic.Pointer[romeclient.Session]
}

// StartRome starts the engine on a Cuven Rome session for link (a ROME1: link; its seed stays in memory only).
// SetDialFirst and SetTransportPreference (HTTPS/3 only: carrier Q only; prefer TCP: carrier T first) apply as for
// the other transports. highSecurity rejects plaintext DNS, keeps no tickets and sends no 0-RTT.
func (e *Engine) StartRome(link string, mtu int64, blockLAN, highSecurity bool) error {
	quiet()
	p := romeParams{link: link, mtu: mtu, blockLAN: blockLAN, highSecurity: highSecurity}
	spec, err := e.romeSpec(p)
	if err != nil {
		return err
	}
	if err := e.startCarrier(spec.carrier, spec.mtu, spec.policy, spec.shaper, spec.open); err != nil {
		return err
	}
	e.protocols.started(ProtocolRome, nil, &p)
	return nil
}

// romeSpec is StartRome's backend for p.
func (e *Engine) romeSpec(p romeParams) (backendSpec, error) {
	l, err := rome.ParseLink(p.link)
	if err != nil {
		return backendSpec{}, err
	}
	cfg := romeclient.Config{
		Link:         l,
		Order:        romeOrder(e.transportPreference()),
		HighSecurity: p.highSecurity,
		// 0-RTT only in 标准模式 without the QUIC persona (the owner's ruling, as Solomon's 快速恢复连接; R1).
		AllowEarly: !p.highSecurity && !chrometls.QUICPersonaOn(),
		Persona:    chrometls.QUICPersonaOn(),
		DialFirst:  e.dialFirst.Load(),
		Network:    currentHint().Key(),
	}
	if p.highSecurity {
		e.rome.mu.Lock()
		clear(e.rome.pending) // 高安全模式 keeps no ticket, not even the keychain's import (R2)
		e.rome.pending, e.rome.store, e.rome.link = nil, nil, ""
		e.rome.mu.Unlock()
	} else {
		cfg.Tickets = e.romeTicketStore(l, p.link)
	}
	policy := packetPolicy{blockPlainDNS: p.highSecurity}
	options := tunnel.Options{MTU: uint32(p.mtu), BlockLAN: p.blockLAN, DialFirst: cfg.DialFirst}
	return backendSpec{blockLAN: p.blockLAN, highSecurity: p.highSecurity, carrier: carrierRome, mtu: p.mtu, policy: policy, open: func(ctx context.Context) (packetTunnel, io.Closer, error) {
		session, err := dialRomeSession(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		stack, err := tunnel.OpenRelay(ctx, session.Relay(), options)
		if err != nil {
			_ = session.Close()
			return nil, nil, err
		}
		e.rome.session.Store(session)
		return stack, romeCloser{e: e, s: session, procs: romeProcsAcquire()}, nil
	}}, nil
}

// romeTicketStore returns the ticket store for link: the one already in use for it (a switch back to Rome keeps its
// tickets), else a new one with the keychain's pending state imported.
func (e *Engine) romeTicketStore(l rome.Link, link string) romeclient.TicketStore {
	e.rome.mu.Lock()
	defer e.rome.mu.Unlock()
	if e.rome.store != nil && e.rome.link == link {
		return e.rome.store
	}
	store := romeclient.NewTicketStore(l)
	_ = store.Import(e.rome.pending) // another link's state imports nothing
	e.rome.pending = nil
	e.rome.store, e.rome.link = store, link
	return store
}

// romeOrder maps the transport preference onto Rome's carriers.
func romeOrder(preference int64) []romeclient.CarrierKind {
	switch preference {
	case transportHTTPS3Only:
		return []romeclient.CarrierKind{romeclient.CarrierQ}
	case transportPreferTCP:
		return []romeclient.CarrierKind{romeclient.CarrierT, romeclient.CarrierQ}
	}
	return nil // the link's carriers, Q first
}

// romeCloser is a Rome backend's transport: the session, which the path reports reach.
type romeCloser struct {
	e     *Engine
	s     *romeclient.Session
	procs func() // releases the procs experiment (rome_procs.go)
}

// NetworkChanged moves the session to a new connection on the new path (the session resumes); with no usable path
// it waits for the next report.
func (c romeCloser) NetworkChanged(h netpath.Hint) bool {
	if h.Available {
		c.s.Reconnect(romeclient.ReconnectPathChange)
	}
	return true
}

// CheckConnection verifies the session's path (a PING, a reconnect after 3 s without a PONG).
func (c romeCloser) CheckConnection() bool {
	c.s.Check()
	return true
}

// Done is closed when the session ended for good.
func (c romeCloser) Done() <-chan struct{} { return c.s.Done() }

func (c romeCloser) Close() error {
	c.e.rome.session.CompareAndSwap(c.s, nil)
	err := c.s.Close()
	if c.procs != nil {
		c.procs()
	}
	return err
}

// SetRomeTickets hands the engine the keychain's Rome resumption state before StartRome (or a switch to Rome);
// empty data clears it. Ignored in 高安全模式.
func (e *Engine) SetRomeTickets(data []byte) {
	quiet()
	if e.protocols.highSecurity() {
		return // 高安全模式: never held (R2)
	}
	e.rome.mu.Lock()
	defer e.rome.mu.Unlock()
	e.rome.pending = append([]byte(nil), data...)
}

// RomeTickets returns the resumption state to keep in the keychain (after the handshake, at sleep and stop); nil in
// 高安全模式 or when there is none. The bytes are secret.
func (e *Engine) RomeTickets() []byte {
	quiet()
	e.rome.mu.Lock()
	store := e.rome.store
	e.rome.mu.Unlock()
	if store == nil {
		return nil
	}
	return store.Export()
}

// fillRome adds the running Rome session's counters to stats while the live session is Rome's (a Rome backend that
// is draining after a switch to Solomon is not reported). No address.
func (e *Engine) fillRome(stats *Stats, carrier string) {
	stats.RomeFlowsLost = -1
	if carrier != carrierRome {
		return
	}
	s := e.rome.session.Load()
	if s == nil {
		return
	}
	st := s.Stats()
	if st.Carrier != 0 {
		stats.RomeCarrier = st.Carrier.String()
	}
	stats.RomeEarly = st.Early
	stats.RomeResumed = int64(st.Resumed)
	stats.RomeFlowsResumed = int64(st.FlowsResumed)
	stats.RomeFlowsLost = int64(st.FlowsLost)
}

// SetRomeExperiments names Cuven Rome's switches (core/rome/exp: research experiments, off unless named; name=off
// or builtin=off turns built-in ones off) as a comma-separated list, for the next StartRome. The app does not call
// it: the built-in switches are on without it. The field lab does.
func SetRomeExperiments(csv string) {
	quiet()
	exp.Set(csv)
}
