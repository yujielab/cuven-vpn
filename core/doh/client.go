// Package doh is the in-house DNS-over-HTTPS client of the core's resolver (DESIGN13 §3.4, D13-RESOLVE): HTTP/2 POST
// of application/dns-message (RFC 8484) over TLS 1.3 only, with the system's trust store, X25519MLKEM768 offered and
// session resumption without early data; one connection, bootstrapped by the profile's fixed addresses.
//
// It cannot reach the network by itself. A Client dials only through a *tunnel.Client, the core's own client stack,
// whose packets enter the tunnel like the device's (TestDialerOnlyInTunnel, TestResolverNoDial): neither the network
// nor the relay reads a name. The HTTP/2 layer (h2.go) is dial-free and may be shared (ROADMAP16 decision 27).
//
// The client sends a message as it is given: DNS-level choices (ID 0, RFC 8467 padding, no ECS) belong to the
// resolver, which prepares the query and restores the client's view of the answer.
package doh

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel"
)

const (
	// DefaultTimeout bounds one exchange, dialing included (DESIGN13 §3.4: 4 s per query).
	DefaultTimeout = 4 * time.Second
	// IdleAfter: a connection unused this long is not trusted with a new query; the next exchange dials again. The
	// check runs when an exchange starts or CloseIdle is called.
	IdleAfter = 60 * time.Second
	// KeepWarmFor: for this long after the last query (or Prewarm) the client keeps its connection warm with an HTTP/2
	// PING every keepWarmEvery, so the next query needs no handshake through the tunnel (Solomon push). Past it the
	// client keeps no timer: no wake-ups while the device is idle.
	KeepWarmFor   = 5 * time.Minute
	keepWarmEvery = 40 * time.Second
	// prewarmTimeout bounds Prewarm's dial.
	prewarmTimeout = 10 * time.Second
	// dialTimeout bounds the TCP and TLS handshakes of one bootstrap address.
	dialTimeout = 3 * time.Second
)

// Config configures a Client.
type Config struct {
	// URL is the DoH endpoint, https://host[:port]/path (RFC 8484 template without variables).
	URL string
	// Bootstrap are the fixed addresses of the endpoint's host, tried in order; the name is never looked up.
	Bootstrap []netip.Addr
	// Stack is the only way out: the core's client stack inside the tunnel.
	Stack *tunnel.Client
	// Timeout bounds one exchange; zero selects DefaultTimeout.
	Timeout time.Duration
	// RootCAs replaces the system's trust store; nil uses it. Tests only.
	RootCAs *x509.CertPool
	// Budget, when set, is shared with the resolver's other DoH clients (answer bytes in flight); nil gives each
	// session its own.
	Budget *Budget
	// VerifyIP, when valid, must also be covered by the server's certificate: RFC 9462 verified discovery, where the
	// designated resolver proves it speaks for the plain server's address.
	VerifyIP netip.Addr
	// NoKeepWarm turns off the keep-warm PINGs (KeepWarmFor); the zero value keeps them on.
	NoKeepWarm bool
}

// Endpoint is a parsed DoH URL.
type Endpoint struct {
	Host string // name the certificate must cover, or an IP literal
	Port uint16
	Path string
}

// ParseURL parses a DoH URL: https, a host, an optional port, a path; no user info, query or fragment.
func ParseURL(raw string) (Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Endpoint{}, errors.New("doh: bad URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return Endpoint{}, errors.New("doh: URL must be https://host/path")
	}
	e := Endpoint{Host: strings.ToLower(u.Hostname()), Port: 443, Path: u.EscapedPath()}
	if e.Path == "" {
		e.Path = "/dns-query"
	}
	if p := u.Port(); p != "" {
		n, err := netip.ParseAddrPort("0.0.0.0:" + p)
		if err != nil || n.Port() == 0 {
			return Endpoint{}, errors.New("doh: bad port")
		}
		e.Port = n.Port()
	}
	if strings.Contains(e.Host, "{") {
		return Endpoint{}, errors.New("doh: URL templates are not supported")
	}
	return e, nil
}

// authority is the :authority of requests.
func (e Endpoint) authority() string {
	host := e.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if e.Port == 443 {
		return host
	}
	return host + ":" + itoa(int(e.Port))
}

func itoa(n int) string {
	var b [8]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}

// Client exchanges DNS messages with one DoH endpoint. Its methods are safe for concurrent use.
type Client struct {
	endpoint  Endpoint
	bootstrap []netip.Addr
	stack     *tunnel.Client
	timeout   time.Duration
	tls       *tls.Config
	verifyIP  netip.Addr
	budget    *Budget

	mu      sync.Mutex
	session *Session
	dialing chan struct{} // closed when the dial in progress ends; nil when none
	// generation counts Resets; a dial started before the last Reset is cancelled and its connection discarded
	// (it went through a path that no longer exists). dialCancel cancels the dial in progress.
	generation uint64
	dialCancel context.CancelFunc
	closed     bool
	// preferred is the index of the bootstrap address that last worked.
	preferred int

	stats counters
	// curve is the key exchange group of the last connection established (tls.CurveID; 0 before the first).
	curve atomic.Uint32

	// noKeepWarm turns the keep-warm PINGs off (Config.NoKeepWarm); lastQuery and warm are under mu.
	noKeepWarm bool
	lastQuery  time.Time
	warm       *time.Timer
}

type counters struct {
	exchanges, failures, dials, dialFailures, resumed, retries atomic.Uint64
}

// Stats are the client's counts, and the TLS key exchange group of its last connection.
type Stats struct {
	Exchanges, Failures, Dials, DialFailures, Resumed, Retries uint64
	// KeyExchange is the group the last connection established negotiated, for example "X25519MLKEM768"; "" before
	// the first connection.
	KeyExchange string
}

// New returns a client; it dials on the first exchange.
func New(cfg Config) (*Client, error) {
	endpoint, err := ParseURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.Stack == nil {
		return nil, errors.New("doh: no client stack")
	}
	var bootstrap []netip.Addr
	for _, a := range cfg.Bootstrap {
		if a.IsValid() && !a.IsUnspecified() {
			bootstrap = append(bootstrap, a.Unmap())
		}
	}
	if literal, err := netip.ParseAddr(endpoint.Host); err == nil {
		bootstrap = append([]netip.Addr{literal.Unmap()}, bootstrap...)
	}
	if len(bootstrap) == 0 {
		return nil, errors.New("doh: no bootstrap address")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	c := &Client{endpoint: endpoint, bootstrap: bootstrap, stack: cfg.Stack, timeout: timeout, verifyIP: cfg.VerifyIP.Unmap(), budget: cfg.Budget,
		noKeepWarm: cfg.NoKeepWarm}
	c.tls = &tls.Config{
		ServerName: endpoint.Host,
		RootCAs:    cfg.RootCAs,
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h2"},
		// Post-quantum key agreement first, classical second; nothing weaker.
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}
	return c, nil
}

// Endpoint returns the parsed endpoint.
func (c *Client) Endpoint() Endpoint { return c.endpoint }

// Stats returns the client's counts.
func (c *Client) Stats() Stats {
	return Stats{
		Exchanges: c.stats.exchanges.Load(), Failures: c.stats.failures.Load(), Dials: c.stats.dials.Load(),
		DialFailures: c.stats.dialFailures.Load(), Resumed: c.stats.resumed.Load(), Retries: c.stats.retries.Load(),
		KeyExchange: c.KeyExchange(),
	}
}

// KeyExchange returns the TLS key exchange group of the last connection established ("" before the first).
func (c *Client) KeyExchange() string {
	if id := tls.CurveID(c.curve.Load()); id != 0 {
		return id.String()
	}
	return ""
}

// Exchange sends query and returns the answer, appended to buf[:0] (see Session.Exchange). It retries once on a fresh
// connection when the connection ended before answering.
func (c *Client) Exchange(ctx context.Context, query, buf []byte) ([]byte, error) {
	c.stats.exchanges.Add(1)
	c.noteQuery()
	return c.exchange(ctx, query, buf)
}

func (c *Client) exchange(ctx context.Context, query, buf []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		s, err := c.sessionFor(ctx)
		if err != nil {
			c.stats.failures.Add(1)
			return nil, err
		}
		answer, err := s.Exchange(ctx, query, buf)
		if errors.Is(err, ErrSessionClosed) && attempt == 0 && ctx.Err() == nil {
			c.drop(s)
			c.stats.retries.Add(1)
			continue
		}
		if err != nil {
			c.stats.failures.Add(1)
			if errors.Is(err, context.DeadlineExceeded) {
				// A connection that let a query time out is not trusted with the next.
				c.drop(s)
			}
			return nil, err
		}
		return answer, nil
	}
}

// ExchangeAsync is Exchange without a waiting goroutine: done receives the answer (appended to buf[:0]) or the error
// exactly once, later, and must not block; query and buf stay the caller's only after done ran. With a connection
// open and a stream free, the exchange costs no goroutine at all (64 queries in flight cost their buffers only);
// otherwise, and for the one retry on a fresh connection, it runs on a goroutine of its own.
func (c *Client) ExchangeAsync(query, buf []byte, done func(answer []byte, err error)) {
	c.stats.exchanges.Add(1)
	c.noteQuery()
	// One time bound for the whole exchange, the retry included.
	deadline := time.Now().Add(c.timeout)
	later := func() {
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		done(c.exchange(ctx, query, buf))
	}
	if s := c.ready(); s != nil {
		err := s.Start(query, buf, c.timeout, func(answer []byte, err error) {
			switch {
			case errors.Is(err, ErrSessionClosed):
				c.drop(s)
				c.stats.retries.Add(1)
				go later()
				return
			case err != nil:
				c.stats.failures.Add(1)
				if errors.Is(err, context.DeadlineExceeded) {
					c.drop(s)
				}
			}
			done(answer, err)
		})
		if err == nil {
			return
		}
	}
	go later()
}

// ready returns the open session if it can take a query now, without dialing or waiting.
func (c *Client) ready() *Session {
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s != nil && s.Usable() && time.Since(s.LastUse()) < IdleAfter {
		return s
	}
	return nil
}

// sessionFor returns a usable session, dialing one if needed. Only one dial runs at a time; others wait for it.
func (c *Client) sessionFor(ctx context.Context) (*Session, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, ErrSessionClosed
		}
		if s := c.session; s != nil {
			if s.Usable() && time.Since(s.LastUse()) < IdleAfter {
				c.mu.Unlock()
				return s, nil
			}
			c.session = nil
			go s.Close()
		}
		if wait := c.dialing; wait != nil {
			c.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		c.dialing = done
		start := c.preferred
		gen := c.generation
		dctx, dcancel := context.WithCancel(ctx)
		c.dialCancel = dcancel
		c.mu.Unlock()

		s, index, err := c.dial(dctx, start)
		dcancel()
		c.mu.Lock()
		if c.dialing == done {
			c.dialing, c.dialCancel = nil, nil
		}
		close(done)
		if gen != c.generation {
			// Reset while dialing: the connection went through the old path. Dial again on the new one.
			c.mu.Unlock()
			if err == nil {
				_ = s.Close()
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		if err == nil {
			if c.closed {
				c.mu.Unlock()
				_ = s.Close()
				return nil, ErrSessionClosed
			}
			c.session, c.preferred = s, index
		}
		c.mu.Unlock()
		return s, err
	}
}

// dial connects to the bootstrap addresses in turn, starting with the one that last worked.
func (c *Client) dial(ctx context.Context, start int) (*Session, int, error) {
	var last error
	for i := range c.bootstrap {
		index := (start + i) % len(c.bootstrap)
		if ctx.Err() != nil {
			break
		}
		c.stats.dials.Add(1)
		s, err := c.dialOne(ctx, c.bootstrap[index])
		if err == nil {
			return s, index, nil
		}
		c.stats.dialFailures.Add(1)
		last = err
	}
	if last == nil {
		last = ctx.Err()
	}
	return nil, 0, last
}

func (c *Client) dialOne(ctx context.Context, addr netip.Addr) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	raw, err := c.stack.DialTCP(ctx, netip.AddrPortFrom(addr, c.endpoint.Port))
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, c.tls)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "h2" || state.Version != tls.VersionTLS13 {
		_ = conn.Close()
		return nil, errors.New("doh: server did not negotiate HTTP/2 over TLS 1.3")
	}
	if c.verifyIP.IsValid() && (len(state.PeerCertificates) == 0 || state.PeerCertificates[0].VerifyHostname(c.verifyIP.String()) != nil) {
		_ = conn.Close()
		return nil, errors.New("doh: the designated resolver's certificate does not cover the plain server's address")
	}
	if state.DidResume {
		c.stats.resumed.Add(1)
	}
	s, err := newSession(conn, c.endpoint.authority(), c.endpoint.Path, c.budget)
	if err == nil {
		c.curve.Store(uint32(state.CurveID))
	}
	return s, err
}

// drop discards s if it is still the current session.
func (c *Client) drop(s *Session) {
	c.mu.Lock()
	if c.session == s {
		c.session = nil
	}
	c.mu.Unlock()
	go s.Close()
}

// CloseIdle closes the connection if it has been idle for IdleAfter. The resolver calls it on events (a network
// change, a query), never from a timer.
func (c *Client) CloseIdle() {
	c.mu.Lock()
	s := c.session
	if s == nil || time.Since(s.LastUse()) < IdleAfter {
		c.mu.Unlock()
		return
	}
	c.session = nil
	c.mu.Unlock()
	_ = s.Close()
}

// Reset closes the connection now, for example after a network change; the next exchange dials again (with
// resumption).
func (c *Client) Reset() {
	c.mu.Lock()
	s := c.session
	c.session = nil
	c.generation++
	// A dial in progress goes through the old path too: cancel it, and let the next caller dial anew at once.
	if c.dialCancel != nil {
		c.dialCancel()
		c.dialCancel = nil
	}
	c.dialing = nil
	c.mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}

// Prewarm dials the connection in the background if none is open, so the first query after a connect, a wake or a
// network change needs no TCP and TLS handshake through the tunnel; the connection is then kept warm for KeepWarmFor.
func (c *Client) Prewarm() {
	c.noteQuery()
	if c.ready() != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), prewarmTimeout)
		defer cancel()
		_, _ = c.sessionFor(ctx)
	}()
}

// noteQuery records a query (or a prewarm) and arms the keep-warm timer.
func (c *Client) noteQuery() {
	if c.noKeepWarm {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastQuery = time.Now()
	if c.warm == nil && !c.closed {
		c.warm = time.AfterFunc(keepWarmEvery, c.keepWarm)
	}
}

// keepWarm PINGs the open connection while a query came within KeepWarmFor, then stops.
func (c *Client) keepWarm() {
	c.mu.Lock()
	if c.closed || time.Since(c.lastQuery) > KeepWarmFor {
		c.warm = nil
		c.mu.Unlock()
		return
	}
	s := c.session
	c.warm.Reset(keepWarmEvery)
	c.mu.Unlock()
	if s != nil && s.Usable() {
		_ = s.Ping()
	}
}

// Close closes the client; exchanges in flight fail.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	if c.warm != nil {
		c.warm.Stop()
		c.warm = nil
	}
	s := c.session
	c.session = nil
	c.mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}

// Warm reports whether a usable connection is open, so an exchange now needs no handshake (RS1's warm figures).
func (c *Client) Warm() bool { return c.ready() != nil }

// SharedBudget returns the budget the client's sessions share, or nil for each session's own.
func (c *Client) SharedBudget() *Budget { return c.budget }
