package cuventransport

import (
	"context"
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
// for a client that is silent or slow), the peek ends at once and the splice delivers what the origin did, instead of
// the relay waiting out its own peek budget.
//
// Cost, stated: every admitted connection, the relay's own included, opens one TCP connection to the origin (closed
// without a byte, or after only the PROXY header, when the token verifies); the admission of the listener bounds
// them.
type originDial struct {
	client net.Conn // the accepted connection, whose peek the watch may end
	cancel context.CancelFunc
	done   chan struct{} // closed once the dial and the watch have ended

	mu        sync.Mutex
	peeking   bool // the hello is still being read
	reading   bool // the watch reads from conn
	discarded bool
	conn      net.Conn
	err       error
	early     []byte // what the origin sent while the hello was read
}

// dialOrigin starts the dial to origin for client. With proxyProtocol the PROXY v2 header naming the client goes
// first, right after the connection is made, as the origin expects it.
func dialOrigin(ctx context.Context, origin string, client net.Conn, proxyProtocol bool) *originDial {
	ctx, cancel := context.WithTimeout(ctx, twinDialTimeout)
	d := &originDial{client: client, cancel: cancel, done: make(chan struct{}), peeking: true}
	var header []byte
	if proxyProtocol {
		header = proxyHeaderV2(client.RemoteAddr(), client.LocalAddr())
	}
	go d.run(ctx, origin, header)
	return d
}

func (d *originDial) run(ctx context.Context, origin string, header []byte) {
	defer close(d.done)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", origin)
	d.cancel()
	if err == nil && header != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(twinDialTimeout))
		if _, err = conn.Write(header); err == nil {
			err = conn.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			conn.Close()
			conn = nil
		}
	}
	d.mu.Lock()
	if conn != nil && d.discarded {
		d.mu.Unlock()
		conn.Close()
		return
	}
	d.conn, d.err = conn, err
	if err != nil || !d.peeking {
		d.mu.Unlock()
		return
	}
	d.reading = true
	d.mu.Unlock()
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	d.mu.Lock()
	d.early = buf[:n]
	if d.peeking {
		// The origin spoke or ended first: the peek ends now and the connection is spliced.
		_ = d.client.SetReadDeadline(time.Now())
	}
	d.mu.Unlock()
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

// wait returns the origin connection, ready for the splice, and what the origin sent while the hello was read. It
// needs peeked first.
func (d *originDial) wait() (net.Conn, []byte, error) {
	<-d.done
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		_ = d.conn.SetReadDeadline(time.Time{})
	}
	if d.err == nil && d.conn == nil {
		return nil, nil, net.ErrClosed
	}
	return d.conn, d.early, d.err
}
