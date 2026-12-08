package cuventransport

import (
	"errors"
	"io"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// expEarlyGate is the relay's R18 experiment switch (core/rome/exp, off by default) that makes the relay itself
// keep to what is safe in a 0-RTT flight (rome/early.go), whatever the client sent.
//
// Without it a flow requested in 0-RTT data is served as any other: its destination is dialed and its optimistic
// bytes are written there before the handshake completes (ROME-v1 §8.3). The only guard against a replayed flight
// is then the ticket's single use (rome.UsedTickets, which refuses when full rather than forget). That makes the
// relay serve a flight at most once; it does not stop the copy from being the one served while the real client,
// refused, sends its flows again on a new connection, so what the flight carried can reach the destination twice.
//
// With it, a flow whose request arrived before its connection's handshake completed gets its destination dialed at
// once (a TCP connection that may open twice does no harm), and of its uplink only a leading TLS ClientHello record
// (rome.ClientHelloLen) is written to the destination before the handshake completes. Every other byte waits for the
// client's Finished, which no copy of the flight can produce: from then on the flight is known to be the client's
// own and not a replay. A flight whose handshake never completes delivers nothing else, and its flows end with its
// connection. The cost to an honest client is nothing: its own handshake completes one round trip after the flight.
const expEarlyGate = "early-gate"

var errRomeEarlyGate = errors.New("Rome early flow ended before its handshake completed")

// romeEarlyGate is a flow's uplink as the early gate lets it through.
type romeEarlyGate struct {
	r       io.Reader
	done    <-chan struct{} // the connection's handshake completed
	end     [2]<-chan struct{}
	open    bool
	decided bool
	allow   int    // bytes of the ClientHello record still to pass before the handshake completes
	held    []byte // read, and waiting for the handshake
	err     error  // the read error that came with held
}

// earlyGate returns the uplink reader for a flow on rc: r itself unless the switch is on and the request came before
// the connection's handshake completed.
func (s *RomeServer) earlyGate(rc *romeConn, sess *romeSession, r io.Reader) io.Reader {
	if rc.carrier != romeQ || rc.quic == nil || !exp.On(expEarlyGate) {
		return r
	}
	select {
	case <-rc.quic.HandshakeComplete():
		return r
	default:
	}
	return &romeEarlyGate{r: r, done: rc.quic.HandshakeComplete(),
		end: [2]<-chan struct{}{sess.done, rc.quic.Context().Done()}}
}

func (g *romeEarlyGate) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !g.open {
		select {
		case <-g.done:
			g.open = true
		default:
		}
	}
	if len(g.held) > 0 || g.err != nil {
		return g.release(p)
	}
	n, err := g.r.Read(p)
	if g.open || n == 0 {
		return n, err
	}
	if !g.decided {
		g.decided = true
		g.allow = rome.ClientHelloLen(p[:n])
	}
	if n <= g.allow {
		g.allow -= n
		return n, err
	}
	pass := g.allow
	g.allow = 0
	g.held, g.err = append(g.held[:0], p[pass:n]...), err
	if pass > 0 {
		return pass, nil
	}
	return g.release(p)
}

// release returns the held bytes once the handshake completed.
func (g *romeEarlyGate) release(p []byte) (int, error) {
	if !g.open {
		select {
		case <-g.done:
			g.open = true
		case <-g.end[0]:
			return 0, errRomeEarlyGate
		case <-g.end[1]:
			return 0, errRomeEarlyGate
		}
	}
	n := copy(p, g.held)
	g.held = g.held[n:]
	if len(g.held) > 0 {
		return n, nil
	}
	err := g.err
	g.held, g.err = nil, nil
	return n, err
}
