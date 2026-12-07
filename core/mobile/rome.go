package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Cuven Rome (ROME-CLIENT §8, task H1): the gomobile surface the app and the tunnel extension use. Rome takes the
// place the Hysteria 2 engine had (DECISIONS #8): core/tunnel's netstack over a romeclient.Session's relay.
// RomeLinkSummary is wire's (W1).

// RomeLinkSummary decodes a ROME1: link and returns a JSON summary without any secret: {"name", "hosts" (count),
// "port", "sni" ("" when none), "pinned", "carriers" ("q", "t" or "qt")}. It returns an error for a malformed link.
func RomeLinkSummary(link string) (string, error) {
	quiet()
	l, err := rome.ParseLink(link)
	if err != nil {
		// A fixed message: ParseLink's can quote a key name taken from the link (wire, R1).
		return "", errRomeLink
	}
	clear(l.Seed[:])
	carriers := ""
	if l.Carriers == 0 || l.Carriers&rome.CarrierQUIC != 0 {
		carriers += "q"
	}
	if l.Carriers == 0 || l.Carriers&rome.CarrierTCP != 0 {
		carriers += "t"
	}
	// Only these fields: never the seed, the key ID, the pin's value or the addresses.
	out, err := json.Marshal(struct {
		Name     string `json:"name"`
		Hosts    int    `json:"hosts"`
		Port     uint16 `json:"port"`
		SNI      string `json:"sni"`
		Pinned   bool   `json:"pinned"`
		Carriers string `json:"carriers"`
	}{l.Name, len(l.Hosts), l.Port, l.SNI, l.Pin != nil, carriers})
	return string(out), err
}

var errRomeLink = errors.New("not a valid ROME1: link")

// carrierRome is Stats.Carrier while a Rome session runs.
const carrierRome = "rome"

// dialRomeSession starts a Rome session (a seam for tests).
var dialRomeSession = func(ctx context.Context, cfg romeclient.Config) (*romeclient.Session, error) {
	s := romeclient.New(cfg)
	if err := s.Start(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// romeState is the engine's Rome state: the keychain import waiting for the next start, the ticket store of the
// session that started, and the running session (for Stats).
type romeState struct {
	mu      sync.Mutex
	pending []byte
	store   romeclient.TicketStore
	session atomic.Pointer[romeclient.Session]
}

// StartRome starts the engine on a Cuven Rome session for link (a ROME1: link; its seed stays in memory only).
// SetDialFirst (连接前先确认目标) and SetTransportPreference (HTTPS/3 only: carrier Q only; prefer TCP: carrier T
// first) apply as for the other transports. highSecurity rejects plaintext DNS, keeps no tickets and sends no 0-RTT.
func (e *Engine) StartRome(link string, mtu int64, blockLAN, highSecurity bool) error {
	quiet()
	l, err := rome.ParseLink(link)
	if err != nil {
		return err
	}
	cfg := romeclient.Config{
		Link:         l,
		Order:        romeOrder(e.transportPreference()),
		HighSecurity: highSecurity,
		// 0-RTT only in 标准模式 without the QUIC persona (the owner's ruling, as Solomon's 快速恢复连接; R1).
		AllowEarly: !highSecurity && !experimentsSmart.Load() && !chrometls.QUICPersonaOn(),
		Persona:    chrometls.QUICPersonaOn(),
		DialFirst:  e.dialFirst.Load(),
		Network:    currentHint().Key(),
	}
	e.rome.mu.Lock()
	pending := e.rome.pending
	e.rome.pending = nil
	e.rome.store = nil
	if !highSecurity {
		store := romeclient.NewTicketStore(l)
		_ = store.Import(pending) // another link's state imports nothing
		cfg.Tickets, e.rome.store = store, store
	}
	e.rome.mu.Unlock()
	policy := packetPolicy{blockPlainDNS: highSecurity}
	options := tunnel.Options{MTU: uint32(mtu), BlockLAN: blockLAN, DialFirst: cfg.DialFirst}
	return e.startCarrier(carrierRome, mtu, policy, nil, func(ctx context.Context) (packetTunnel, io.Closer, error) {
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
		return stack, romeCloser{e: e, s: session}, nil
	})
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

type romeCloser struct {
	e *Engine
	s *romeclient.Session
}

// NetworkChanged moves the session to a new connection on the new path (the session resumes; QUIC migration is not
// relied on); with no usable path it waits for the next report.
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

func (c romeCloser) Close() error {
	c.e.rome.session.CompareAndSwap(c.s, nil)
	return c.s.Close()
}

// SetRomeTickets hands the engine the keychain's Rome resumption state before StartRome; empty data clears it.
// StartRome ignores it in 高安全模式.
func (e *Engine) SetRomeTickets(data []byte) {
	quiet()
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

// fillRome adds the running Rome session's counters to stats (no addresses).
func (e *Engine) fillRome(stats *Stats) {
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
