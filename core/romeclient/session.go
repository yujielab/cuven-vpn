package romeclient

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Session is one Rome session: it lives on one connection at a time and moves to a new one on Reconnect or when the
// connection is lost (spec §8.2). R0 gives its surface; R1 fills in Start, the session stream and reconnection, R2
// the TCP flows.
type Session struct {
	cfg     Config
	tickets TicketStore
	udp     udpMux

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once

	mu    sync.Mutex
	stats Stats
	err   error
}

// New returns a session for cfg; Start connects it.
func New(cfg Config) *Session {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{cfg: cfg, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	s.tickets = cfg.Tickets
	if s.tickets == nil {
		s.tickets = noTickets{}
	}
	s.udp = newUDPMux(s)
	return s
}

// errNotImplemented marks R1/R2's parts while R0's contract is all there is.
var errNotImplemented = errors.New("romeclient: not implemented yet (R1/R2)")

// Start dials (dialRace), sends the session request with pipelining and waits for its 200. It returns an error the
// engine reports when no carrier connects or the server refuses the login.
func (s *Session) Start(ctx context.Context) error { return errNotImplemented }

// OpenTCP opens a resumable TCP flow to address ("ip:port"; spec §6). With DialFirst it returns after the 200.
func (s *Session) OpenTCP(ctx context.Context, address string) (net.Conn, error) {
	return nil, errNotImplemented
}

// OpenUDP returns a UDP session for one local socket (D1).
func (s *Session) OpenUDP() (tunnel.UDPSession, error) { return s.udp.open() }

// Reconnect moves the session to a new connection (spec §8.2): the engine's path change, wake and dead-path checks.
func (s *Session) Reconnect(reason ReconnectReason) {}

// Done is closed when the session ended for good: refused, GOAWAY 1 or 2, the resume window spent, or Close.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err returns why the session ended (nil while it runs).
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Stats returns the session's counters.
func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Close ends the session (the session stream closes: the server ends its flows).
func (s *Session) Close() error {
	s.end(nil)
	return nil
}

func (s *Session) end(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		s.cancel()
		s.udp.close()
		close(s.done)
	})
}

// flowConn is a TCP flow as the netstack sees it (R2).
type flowConn struct {
	net.Conn
}
