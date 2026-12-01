package wg

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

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

// udpPending is a raw UDP carrier before its probe; it needs no handshake.
type udpPending struct{ carrier *udpCarrier }

func (p udpPending) authorize(context.Context) (carrierConn, *cuventransport.Codec, error) {
	return p.carrier, p.carrier.codec, nil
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

func (s *udpCarrier) migrate(_ context.Context, hint netpath.Hint) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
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
