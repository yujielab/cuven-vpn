package wg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// udpCarrier sends envelopes as plain UDP datagrams, for profiles without
// HTTPS/3. Its socket moves to a new network with netpath.SwapConn.
type udpCarrier struct {
	socket *netpath.SwapConn
	remote *net.UDPAddr
	peer   netip.AddrPort
	codec  *cuventransport.Codec
	// envelopes counts authenticated envelopes from the relay; the bind
	// adds them.
	envelopes atomic.Uint64
	// pq is set once the carrier runs on a post-quantum session key: the
	// relay knows that key only at this socket's address, so the carrier
	// never moves (migrate fails, and the manager dials a new carrier with
	// a new exchange).
	pq atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
	buffer [cuventransport.MaxDatagramSize + 1]byte
	close  sync.Once
}

var _ carrierConn = (*udpCarrier)(nil)

func dialUDPCarrier(endpoint netip.AddrPort, hint netpath.Hint, codec *cuventransport.Codec) (*udpCarrier, error) {
	endpoint = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
	socket, err := netpath.ListenSwap(endpoint, hint)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &udpCarrier{
		socket: socket, remote: net.UDPAddrFromAddrPort(endpoint), peer: endpoint, codec: codec,
		ctx: ctx, cancel: cancel,
	}, nil
}

// udpPending is a raw UDP carrier before its probe. It needs no handshake,
// unless pq asks for DESIGN15 I12a's post-quantum exchange.
type udpPending struct {
	carrier *udpCarrier
	pq      bool
}

// ErrPostQuantumUnavailable is returned when 后量子前向安全 is on and the raw
// UDP relay completed no post-quantum exchange: an older relay, or a path
// that loses the large PQInit envelope. Nothing is sent in the meantime.
var ErrPostQuantumUnavailable = errors.New("Cuven relay completed no post-quantum key exchange")

// pqAttempts and pqAttemptTimeout bound the exchange: a lost PQInit or PQAck
// is retransmitted (same payload, so the relay answers with the same PQAck).
const (
	pqAttempts       = 4
	pqAttemptTimeout = 750 * time.Millisecond
)

func (p udpPending) authorize(ctx context.Context) (carrierConn, *cuventransport.Codec, error) {
	if !p.pq {
		return p.carrier, p.carrier.codec, nil
	}
	session, err := p.carrier.exchangePQ(ctx)
	if err != nil {
		_ = p.carrier.Close()
		return nil, nil, err
	}
	p.carrier.pq.Store(true)
	return p.carrier, session, nil
}

// exchangePQ runs the I12a exchange on the carrier's socket before any other
// reader exists and returns the session codec. It fails closed: without a
// valid PQAck it returns ErrPostQuantumUnavailable.
func (s *udpCarrier) exchangePQ(ctx context.Context) (*cuventransport.Codec, error) {
	initiator, err := cuventransport.NewPQInitiator()
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.socket.SetReadDeadline(time.Time{}) }()
	var cleartext [cuventransport.MaxDatagramSize]byte
	for range pqAttempts {
		// Unpadded: the smallest datagram that carries the exchange.
		envelope, err := s.codec.SealLimit(cuventransport.ClientToServer, cuventransport.PQInit, initiator.Payload(),
			cuventransport.PQInitWire)
		if err != nil {
			return nil, err
		}
		if err := s.writePacket(envelope); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(pqAttemptTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err := s.socket.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
		for {
			packet, err := s.readPacket()
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					break
				}
				return nil, err
			}
			kind, payload, err := s.codec.OpenTo(cuventransport.ServerToClient, cleartext[:0], packet)
			if err != nil || kind != cuventransport.PQAck || !initiator.Answers(payload) {
				// Not an answer to this PQInit: a replayed or another
				// client's PQAck ends nothing.
				continue
			}
			session, err := initiator.Finish(s.codec, payload)
			clear(payload)
			if err != nil {
				return nil, ErrPostQuantumUnavailable
			}
			s.envelopes.Add(1)
			return session, nil
		}
	}
	return nil, ErrPostQuantumUnavailable
}

func (p udpPending) abandon() { _ = p.carrier.Close() }

func (s *udpCarrier) kind() Carrier { return CarrierUDP }

func (s *udpCarrier) readPacket() ([]byte, error) {
	for {
		n, from, err := s.socket.ReadFrom(s.buffer[:])
		if err != nil {
			if s.ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			return nil, err
		}
		addr, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		source := addr.AddrPort()
		if netip.AddrPortFrom(source.Addr().Unmap(), source.Port()) != s.peer {
			continue
		}
		return s.buffer[:n], nil
	}
}

func (s *udpCarrier) writePacket(envelope []byte) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	_, err := s.socket.WriteTo(envelope, s.remote)
	return err
}

func (s *udpCarrier) writeCover(envelope []byte) bool { return s.writePacket(envelope) == nil }

func (s *udpCarrier) maxEnvelope() int { return cuventransport.MaxDatagramSize }

func (s *udpCarrier) stats() carrierStats { return carrierStats{} }

func (s *udpCarrier) packetsReceived() uint64 { return s.envelopes.Load() }

func (s *udpCarrier) relayFeatures() cuventransport.RelayFeatures {
	return cuventransport.RelayFeatures{}
}

// errPQNoMigration makes the manager replace a post-quantum raw UDP carrier
// instead of moving it to a new socket.
var errPQNoMigration = errors.New("a post-quantum raw UDP carrier is replaced, not migrated")

func (s *udpCarrier) migrate(_ context.Context, hint netpath.Hint) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	if s.pq.Load() {
		return errPQNoMigration
	}
	return s.socket.Swap(hint)
}

func (s *udpCarrier) setWriteErrorHandler(f func()) { s.socket.OnWriteError(f) }

func (s *udpCarrier) done() <-chan struct{} { return s.ctx.Done() }

func (s *udpCarrier) Close() error {
	s.close.Do(func() {
		s.cancel()
		_ = s.socket.Close()
	})
	return nil
}
