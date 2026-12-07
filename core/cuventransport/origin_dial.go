package cuventransport

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// originDial is a connection to the origin (shape T, twin.go, and PROBE-1's Mirage origin) that is started when a
// connection is accepted, while its ClientHello is still being read (DESIGN19 PROBE-1). A connection that turns out
// to carry a valid token discards it; every other one is spliced to it. So the origin sees each visitor's
// connection from about the moment the visitor connected: its own timeouts (a silent client, a partial hello) run
// from then, as when the visitor reaches it directly, and the splice adds no connection setup to the first answer.
//
// While the hello is read the dial also watches the origin: when the origin sends or closes first (its own timeout
// for a client that is silent or slow), or cannot be reached, the peek ends, and the splice delivers what the origin
// did (its bytes, then its FIN or reset), instead of the relay waiting out its own peek budget. It never ends sooner
// than originPeekGrace after the accept: an origin that closes at once (overloaded, restarting, a per-address limit)
// would otherwise cut the peek of a device whose hello is still on its way and splice it to the origin. A device's
// hello normally follows its connect within one round trip; one that arrives later than originPeekGrace while the
// origin has already ended goes to the origin (stated residual).
//
// Cost, stated: every admitted connection, a device's included, opens one TCP connection to the origin, closed
// without a byte when the token verifies; the admission of the listener bounds them. With the PROXY protocol the
// header naming the client is written only once the connection is spliced, so a device's address never reaches the
// origin (DESIGN19 PROBE-1, R2).
type originDial struct {
	client   net.Conn // the accepted connection, whose peek the watch may end
	accepted time.Time
	cancel   context.CancelFunc
	done     chan struct{} // closed once the dial and the watch have ended

	mu        sync.Mutex
	peeking   bool // the hello is still being read
	reading   bool // the watch reads from conn
	discarded bool
	conn      net.Conn
	err       error
	early     []byte // what the origin sent while the hello was read
	earlyErr  error  // how the origin's side ended while the hello was read (nil: it did not)
	header    []byte // the PROXY v2 header, written by wait for a splice (nil: none)
}

// originPeekGrace is how long after the accept the watch waits at least before it ends a peek.
var originPeekGrace = time.Second

// dialOrigin starts the dial to origin for client. With proxyProtocol, wait writes the PROXY v2 header naming the
// client first, before any of the client's bytes: only for a connection that is spliced.
//
// onFail, when not nil, is called when the dial itself fails (not when it is discarded or ctx ends).
func dialOrigin(ctx context.Context, origin string, client net.Conn, proxyProtocol bool, onFail func()) *originDial {
	ctx, cancel := context.WithTimeout(ctx, twinDialTimeout)
	d := &originDial{client: client, accepted: time.Now(), cancel: cancel, done: make(chan struct{}), peeking: true}
	if proxyProtocol {
		d.header = proxyHeaderV2(client.RemoteAddr(), client.LocalAddr())
	}
	go d.run(ctx, origin, onFail)
	return d
}

func (d *originDial) run(ctx context.Context, origin string, onFail func()) {
	defer close(d.done)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", origin)
	// A dial counts as failed unless it was discarded (cancelled): its own timeout (a blackholed origin, SYNs
	// dropped) counts too, so the route goes down instead of making each visitor wait twinDialTimeout.
	failed := err != nil && !errors.Is(ctx.Err(), context.Canceled)
	d.cancel()
	if failed && onFail != nil {
		onFail()
	}
	d.mu.Lock()
	if conn != nil && d.discarded {
		d.mu.Unlock()
		conn.Close()
		return
	}
	d.conn, d.err = conn, err
	if err != nil && d.peeking {
		// The origin cannot be reached: the client sees that (a reset) instead of waiting out the peek.
		d.endPeekLocked()
	}
	if err != nil || !d.peeking {
		d.mu.Unlock()
		return
	}
	d.reading = true
	d.mu.Unlock()
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	d.mu.Lock()
	d.early = buf[:n]
	if d.peeking {
		// The origin spoke or ended first: the peek ends and the connection is spliced.
		if n == 0 {
			d.earlyErr = err
		}
		d.endPeekLocked()
	}
	d.mu.Unlock()
}

// endPeekLocked ends the client's peek now, or at originPeekGrace after the accept if that is later. d.mu is held.
func (d *originDial) endPeekLocked() {
	end := d.accepted.Add(originPeekGrace)
	if now := time.Now(); now.After(end) {
		end = now
	}
	_ = d.client.SetReadDeadline(end)
}

// peeked tells the watch that the hello has been read (or the peek ended): it stops touching the client and stops
// reading from the origin.
func (d *originDial) peeked() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.peeking = false
	if d.reading {
		_ = d.conn.SetReadDeadline(time.Unix(1, 0))
	}
}

// discard closes the origin connection, now or once the dial ends: the client goes to the relay or elsewhere.
func (d *originDial) discard() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.peeking = false
	d.discarded = true
	conn := d.conn
	d.mu.Unlock()
	d.cancel()
	if conn != nil {
		conn.Close()
	}
}

// wait returns the origin connection, ready for the splice (its PROXY header written), and what the origin sent
// while the hello was read. It needs peeked first.
//
// earlyErr is how the origin's side ended while the hello was read, if it did (its reset is the client's to see).
func (d *originDial) wait() (conn net.Conn, early []byte, earlyErr, err error) {
	<-d.done
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		_ = d.conn.SetReadDeadline(time.Time{})
	}
	if d.err == nil && d.conn == nil {
		return nil, nil, nil, net.ErrClosed
	}
	if d.err == nil && d.header != nil {
		_ = d.conn.SetWriteDeadline(time.Now().Add(twinDialTimeout))
		_, err := d.conn.Write(d.header)
		_ = d.conn.SetWriteDeadline(time.Time{})
		if err != nil {
			d.conn.Close()
			return nil, nil, nil, err
		}
	}
	return d.conn, d.early, d.earlyErr, d.err
}
