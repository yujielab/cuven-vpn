// Package tunnel translates packets from an iOS packet flow to Hysteria 2 relays.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/hy2"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	defaultMTU      = 1280
	maxPacketSize   = 65535 + header.IPv6MinimumSize
	packetQueueSize = 256
	// forwarderInFlight bounds the connects gVisor's forwarder holds from the SYN until the handler completes it: the
	// handshake, and with DialFirst also the relay's open (a tunnel RTT plus the origin's). A SYN past it is dropped
	// and costs the device a 1 s retransmit. The old 32 already lost SYNs in a burst of 50 connects without DialFirst
	// (TestPageLoadUnderForwarderCap, 300 ms RTT), so the raise is on whatever DialFirst says. It equals the TCP flow
	// limit: each pending connect is one handler goroutine (a few KiB) holding, or refused, one of those flow slots,
	// with no endpoint or 64 KiB buffers until it is accepted, so the flow pool's bound holds.
	forwarderInFlight = tcpFlowLimit
	tcpBufferSize     = 64 << 10
)

var (
	ErrClosed        = errors.New("packet tunnel closed")
	ErrInvalidPacket = errors.New("invalid IP packet")
)

type Options struct {
	// MTU must match the packet tunnel interface. Zero selects 1280.
	MTU uint32
	// BlockLAN rejects local TCP and UDP destinations before creating a relay.
	// Destinations that IsAlwaysBlocked reports are rejected either way.
	BlockLAN bool
	// DialFirst answers a device's SYN only once the relay's open succeeded, and resets it before any handshake when
	// the open fails (D17-A2b, 实验性, off by default). Off, a connect() is accepted at once and reset if the open
	// then fails, as before.
	DialFirst bool
}

type Tunnel struct {
	relay    relayTransport
	ctx      context.Context
	cancel   context.CancelFunc
	stack    *stack.Stack
	link     *channel.Endpoint
	nic      tcpip.NICID
	blockLAN bool
	// dialFirst is Options.DialFirst.
	dialFirst bool

	inputMu   sync.Mutex
	closeOnce sync.Once
	flowMu    sync.Mutex
	flows     sync.WaitGroup
	epoch     time.Time
	limits    flowLimits
	tcpFlows  flowPool
	udpFlows  flowPool
	dnsFlows  flowPool
}

type relayTransport struct {
	openTCP func(context.Context, string) (net.Conn, error)
	openUDP func() (udpSession, error)
	// openUDPFlow is Relay.OpenUDPFlow (nil: openUDP).
	openUDPFlow func(ctx context.Context, source, destination netip.AddrPort) (UDPSession, error)
	done        <-chan struct{}
}

// Relay is what the packet pipeline needs from a proxy transport, such as
// an hy2.Session that replaces its connection by itself.
type Relay struct {
	// OpenTCP opens a proxied TCP connection to address.
	OpenTCP func(context.Context, string) (net.Conn, error)
	// OpenUDP opens a session for one local UDP flow.
	OpenUDP func() (UDPSession, error)
	// OpenUDPFlow, when set, replaces OpenUDP: it opens the session of the local UDP flow from source to destination,
	// for a transport that carries each flow to one destination (UDP-TERM). ctx ends with the flow. A session's Send
	// is then always to destination.
	OpenUDPFlow func(ctx context.Context, source, destination netip.AddrPort) (UDPSession, error)
	// Done is closed when the transport can no longer proxy traffic; the
	// pipeline then closes. Nil means never.
	Done <-chan struct{}
}

// OpenRelay starts a packet pipeline on a relay. The caller owns the relay.
func OpenRelay(ctx context.Context, relay Relay, options Options) (*Tunnel, error) {
	if relay.OpenTCP == nil || relay.OpenUDP == nil && relay.OpenUDPFlow == nil {
		return nil, errors.New("missing proxy transport")
	}
	return open(ctx, relayTransport{openTCP: relay.OpenTCP, openUDP: relay.OpenUDP, openUDPFlow: relay.OpenUDPFlow,
		done: relay.Done}, options)
}

// Open starts a packet pipeline on an authenticated client. The caller owns client.
func Open(ctx context.Context, client *hy2.Client, options Options) (*Tunnel, error) {
	if client == nil {
		return nil, errors.New("missing Hysteria 2 client")
	}
	return OpenRelay(ctx, Relay{
		OpenTCP: client.OpenTCP,
		OpenUDP: func() (UDPSession, error) { return client.OpenUDP() },
		Done:    client.Done(),
	}, options)
}

func open(ctx context.Context, relay relayTransport, options Options) (*Tunnel, error) {
	return openWithLimits(ctx, relay, options, defaultFlowLimits)
}

func openWithLimits(ctx context.Context, relay relayTransport, options Options, limits flowLimits) (*Tunnel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if options.MTU == 0 {
		options.MTU = defaultMTU
	}
	if options.MTU < defaultMTU || options.MTU > 65535 {
		return nil, fmt.Errorf("unsupported tunnel MTU %d", options.MTU)
	}
	ctx, cancel := context.WithCancel(ctx)
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t := &Tunnel{
		relay: relay,
		ctx:   ctx, cancel: cancel,
		stack: st, link: channel.New(packetQueueSize, options.MTU, ""), nic: st.NextNICID(),
		blockLAN: options.BlockLAN, dialFirst: options.DialFirst,
		epoch:    time.Now(),
		limits:   limits,
		tcpFlows: newFlowPool(limits.tcp, limits.tcpEvictIdle, limits.tcpEvictWait),
		udpFlows: newFlowPool(limits.udp, 0, limits.udpEvictWait),
		dnsFlows: newFlowPool(limits.dns, 0, limits.udpEvictWait),
	}
	if err := t.configure(); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("configure IP stack: %s", err)
	}
	go func() {
		select {
		case <-relay.done:
		case <-ctx.Done():
		}
		_ = t.Close()
	}()
	return t, nil
}

// noTimeWait is SetNoTimeWait's switch, read by each netstack opened afterwards.
var noTimeWait atomic.Bool

// On by default (a bug fix, lead 2026-12-09); SetNoTimeWait(false) keeps gVisor's 60 s for one release.
func init() { noTimeWait.Store(true) }

// SetNoTimeWait (on by default; the 68 s page stall, latency track 0e4b288) gives the netstacks opened afterwards
// no TIME_WAIT. The netstack is the active closer of every connection whose destination closes first, and gVisor
// hands a new SYN for a pair in TIME_WAIT only to a listening endpoint; behind a forwarder there is none, so the SYN
// (and each retransmission) of a device connecting again from the same address and port to the same destination
// was dropped for gVisor's default 60 s. Safe here because the peer is the device's own stack across the TUN:
//   - the final ACK of the device's FIN is still sent (it leaves while the FIN is processed, before the zero-length
//     TIME_WAIT timer fires); if it is lost, the device's retransmitted FIN finds no endpoint and gets a reset,
//     which closes a socket the app has already closed;
//   - no old segment can arrive late: the TUN neither reorders nor duplicates, the device is the passive closer
//     and cannot reuse the pair until its LAST_ACK ends, and everything it sent before its FIN arrives before it.
//
// Shared code (Solomon, Rome, Hysteria 2 all run this netstack); the reasoning holds for each.
func SetNoTimeWait(on bool) { noTimeWait.Store(on) }

func (t *Tunnel) configure() tcpip.Error {
	st := t.stack
	// The iOS extension has its own memory budget. Bound both directions of
	// each split TCP flow so a slow remote stream applies backpressure.
	tcpSend := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: tcpBufferSize, Max: tcpBufferSize}
	tcpReceive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: tcpBufferSize, Max: tcpBufferSize}
	opts := []tcpip.SettableTransportProtocolOption{&tcpSend, &tcpReceive}
	if noTimeWait.Load() {
		tcpTimeWait := tcpip.TCPTimeWaitTimeoutOption(0)
		opts = append(opts, &tcpTimeWait)
	}
	for _, opt := range opts {
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			return err
		}
	}
	tcpForwarder := tcp.NewForwarder(st, tcpBufferSize, forwarderInFlight, t.forwardTCP)
	udpForwarder := udp.NewForwarder(st, t.forwardUDP)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	if err := st.CreateNIC(t.nic, t.link); err != nil {
		return err
	}
	// Transparent forwarding accepts any destination and emits replies with
	// the original destination as their source.
	if err := st.SetPromiscuousMode(t.nic, true); err != nil {
		return err
	}
	if err := st.SetSpoofing(t.nic, true); err != nil {
		return err
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: t.nic},
		{Destination: header.IPv6EmptySubnet, NIC: t.nic},
	})
	return nil
}

// WritePacket injects one raw IPv4 or IPv6 packet. It takes a copy before
// returning so the caller can reuse its buffer immediately.
func (t *Tunnel) WritePacket(packet []byte) error {
	if len(packet) == 0 || len(packet) > maxPacketSize {
		return ErrInvalidPacket
	}
	var proto tcpip.NetworkProtocolNumber
	switch {
	case packet[0]>>4 == 4 && len(packet) >= header.IPv4MinimumSize:
		proto = ipv4.ProtocolNumber
	case packet[0]>>4 == 6 && len(packet) >= header.IPv6MinimumSize:
		proto = ipv6.ProtocolNumber
	default:
		return ErrInvalidPacket
	}

	t.inputMu.Lock()
	defer t.inputMu.Unlock()
	if t.ctx.Err() != nil {
		return ErrClosed
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	t.link.InjectInbound(proto, pkt)
	pkt.DecRef()
	return nil
}

// ReadPacket waits for a packet to return to the OS.
func (t *Tunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	if t.ctx.Err() != nil {
		return nil, ErrClosed
	}
	if pkt := t.link.ReadContext(ctx); pkt != nil {
		return copyPacket(pkt), nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrClosed
}

// TryReadPacket immediately returns the next queued packet or nil.
func (t *Tunnel) TryReadPacket() []byte {
	if t.ctx.Err() != nil {
		return nil
	}
	if pkt := t.link.Read(); pkt != nil {
		return copyPacket(pkt)
	}
	return nil
}

func copyPacket(pkt *stack.PacketBuffer) []byte {
	defer pkt.DecRef()
	out := make([]byte, 0, pkt.Size())
	views, offset := pkt.AsViewList()
	for view := views.Front(); view != nil; view = view.Next() {
		data := view.AsSlice()
		if offset >= len(data) {
			offset -= len(data)
			continue
		}
		out = append(out, data[offset:]...)
		offset = 0
	}
	return out
}

// Close is safe to call concurrently and unblocks packet readers.
func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		// A flow that observed the old context must register with the wait
		// group before we can start waiting for teardown.
		t.flowMu.Lock()
		t.flowMu.Unlock()
		t.inputMu.Lock()
		t.link.Close()
		_ = t.stack.RemoveNIC(t.nic)
		t.inputMu.Unlock()
		t.stack.Close()
		t.flows.Wait()
		t.stack.Wait()
	})
	return nil
}

// NoTimeWait reports SetNoTimeWait's switch (the lab's switch dump).
func NoTimeWait() bool { return noTimeWait.Load() }
