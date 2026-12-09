package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	tcpOpenTimeout = 10 * time.Second
	udpIdleTimeout = 60 * time.Second
	dnsIdleTimeout = 10 * time.Second
	udpBufferSize  = 65535
	udpSocketSize  = 16 << 10
)

var tcpBuffers = sync.Pool{New: func() any { return new([16 << 10]byte) }}

// UDPSession relays the datagrams of one local UDP flow.
type UDPSession interface {
	Send([]byte, string) error
	Receive(context.Context) ([]byte, string, error)
	Close() error
}

// udpSession is the package's name for UDPSession.
type udpSession = UDPSession

func destination(id stack.TransportEndpointID) netip.AddrPort {
	addr, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(addr.Unmap(), id.LocalPort)
}

// rejectDestination applies the destination policy before any relay is opened.
func (t *Tunnel) rejectDestination(address netip.Addr) bool {
	return IsAlwaysBlocked(address) || (t.blockLAN && IsLocalDestination(address))
}

func (t *Tunnel) forwardTCP(request *tcp.ForwarderRequest) {
	address := destination(request.ID())
	if t.rejectDestination(address.Addr()) {
		request.Complete(t.ctx.Err() == nil)
		return
	}
	flow := t.beginFlow(&t.tcpFlows)
	if flow == nil {
		request.Complete(t.ctx.Err() == nil)
		return
	}
	defer t.endFlow(flow)

	var (
		local    *gonet.TCPConn
		endpoint tcpip.Endpoint
		remote   net.Conn
	)
	id := request.ID()
	sourceAddr, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	source := netip.AddrPortFrom(sourceAddr.Unmap(), id.RemotePort)
	if t.dialFirst {
		// Dial first (D17-A2b, 实验性): the device's SYN is answered only once the open has succeeded, so a refused,
		// unreachable or silent origin fails connect() with a reset before any handshake, as a closed port does.
		// Hysteria 2 reports only success or failure, so every failure is a reset. The pending request holds its
		// forwarder slot for the open (forwarderInFlight). An open that fails with ErrFallback (TCP-TERM: the
		// caller sends the SYN another way) is dropped without a reset.
		var err error
		if remote, err = t.open(flow, source, address); remote == nil {
			request.Complete(t.ctx.Err() == nil && !errors.Is(err, ErrFallback))
			return
		}
		defer remote.Close()
		if local, endpoint = t.accept(request); local == nil {
			return
		}
		defer local.Close()
	} else {
		if local, endpoint = t.accept(request); local == nil {
			return
		}
		defer local.Close()
		if remote, _ = t.open(flow, source, address); remote == nil {
			endpoint.Abort()
			return
		}
		defer remote.Close()
	}
	// Tunnel shutdown and eviction both reset the flow.
	stop := context.AfterFunc(flow.ctx, func() {
		endpoint.Abort()
		_ = remote.Close()
	})
	defer stop()
	flow.touch()

	sends := make(chan error, 1)
	go func() { sends <- copyTCP(remote, local, flow) }()
	if err := copyTCP(local, remote, flow); err != nil {
		endpoint.Abort()
		_ = remote.Close()
	}
	if err := <-sends; err != nil {
		endpoint.Abort()
	}
}

func copyTCP(dst, src net.Conn, flow *flow) error {
	buf := tcpBuffers.Get().(*[16 << 10]byte)
	defer tcpBuffers.Put(buf)
	_, err := io.CopyBuffer(dst, activityReader{reader: src, flow: flow}, buf[:])
	if err == nil {
		// Keep the read side alive after sending FIN on a split connection.
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			err = half.CloseWrite()
		} else {
			err = dst.Close()
		}
	}
	if err != nil {
		_ = dst.Close()
		_ = src.Close()
	}
	return err
}

func (t *Tunnel) forwardUDP(request *udp.ForwarderRequest) bool {
	address := destination(request.ID())
	if t.rejectDestination(address.Addr()) {
		return false
	}
	pool, idle := &t.udpFlows, t.limits.udpIdle
	if address.Port() == 53 {
		pool, idle = &t.dnsFlows, t.limits.dnsIdle
	}
	flow := t.beginFlow(pool)
	if flow == nil {
		return false
	}
	var (
		session udpSession
		err     error
	)
	if t.relay.openUDPFlow != nil {
		id := request.ID()
		sourceAddr, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
		session, err = t.relay.openUDPFlow(flow.ctx, netip.AddrPortFrom(sourceAddr.Unmap(), id.RemotePort), address)
	} else {
		session, err = t.relay.openUDP()
	}
	if err != nil {
		t.endFlow(flow)
		return false
	}
	var events waiter.Queue
	endpoint, endpointErr := request.CreateEndpoint(&events)
	if endpointErr != nil {
		_ = session.Close()
		t.endFlow(flow)
		return false
	}
	endpoint.SocketOptions().SetReceiveBufferSize(udpSocketSize, false)
	local := gonet.NewUDPConn(&events, endpoint)
	go t.relayUDP(flow, local, session, address, idle)
	return true
}

// Hysteria datagram sessions are scoped to one local UDP 4-tuple. This keeps
// concurrent requests from the same device isolated and preserves DNS replies.
func (t *Tunnel) relayUDP(flow *flow, local *gonet.UDPConn, session udpSession, address netip.AddrPort, idle time.Duration) {
	defer t.endFlow(flow)
	ctx := flow.ctx
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer local.Close()
		for ctx.Err() == nil {
			payload, source, err := session.Receive(ctx)
			if err != nil {
				return
			}
			from, err := netip.ParseAddrPort(source)
			if err != nil || netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != address {
				continue
			}
			// Touch before the write: once the write returns, the app may already have the payload and act on
			// it, so a touch after it could land later than activity on another flow that the payload caused.
			flow.touch()
			_, _ = local.Write(payload)
		}
	}()
	// Eviction and tunnel shutdown cancel ctx. Closing the local socket
	// unblocks the read below even if the session does not observe ctx.
	stop := context.AfterFunc(ctx, func() { _ = local.Close() })

	_ = local.SetReadDeadline(flow.idleDeadline(idle))
	buf := make([]byte, udpBufferSize)
	target := address.String()
	for ctx.Err() == nil {
		n, err := local.Read(buf)
		if err == nil {
			flow.touch()
			// A lost or oversized datagram is isolated to this UDP write.
			_ = session.Send(buf[:n], target)
			continue
		}
		if !os.IsTimeout(err) {
			break
		}
		deadline := flow.idleDeadline(idle)
		if time.Until(deadline) <= 0 {
			break
		}
		_ = local.SetReadDeadline(deadline)
	}
	stop()
	flow.cancel()
	_ = local.Close()
	// Closing the session unblocks a Receive that does not observe ctx.
	_ = session.Close()
	<-readerDone
}

// accept answers the device's SYN and completes the request; nil when the endpoint could not be created.
func (t *Tunnel) accept(request *tcp.ForwarderRequest) (*gonet.TCPConn, tcpip.Endpoint) {
	var events waiter.Queue
	endpoint, err := request.CreateEndpoint(&events)
	request.Complete(err != nil && t.ctx.Err() == nil)
	if err != nil {
		return nil, nil
	}
	return gonet.NewTCPConn(&events, endpoint), endpoint
}

// open opens the relayed connection to address, bounded by tcpOpenTimeout and the flow; nil and the error on
// failure. The open's context carries the device's source address (FlowSource).
func (t *Tunnel) open(flow *flow, source, address netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.WithValue(flow.ctx, flowSourceKey{}, source), tcpOpenTimeout)
	defer cancel()
	remote, err := t.relay.openTCP(ctx, address.String())
	if err != nil {
		return nil, err
	}
	return remote, nil
}

// ErrFallback, returned (wrapped) by Relay.OpenTCP with DialFirst, drops the device's SYN without a reset: the
// caller sends the connection another way (TCP-TERM: the SYN is re-injected into WireGuard).
var ErrFallback = errors.New("tunnel: TCP open falls back")

type flowSourceKey struct{}

// FlowSource returns the device's source address of the TCP flow Relay.OpenTCP is opening.
func FlowSource(ctx context.Context) (netip.AddrPort, bool) {
	source, ok := ctx.Value(flowSourceKey{}).(netip.AddrPort)
	return source, ok
}
