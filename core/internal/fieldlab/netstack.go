//go:build fieldlab && advlab

package fieldlab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Stack is a userspace TCP/IP stack (gVisor) on one end of a tunnel: the
// inner network of the WireGuard-based rows, which need no TUN device, no
// root and no namespace. Inner TCP runs gVisor's CUBIC on both ends, the same
// for every WireGuard-based row (Solomon and bare WireGuard).
type Stack struct {
	s      *stack.Stack
	nic    tcpip.NICID
	link   *channel.Endpoint
	addr   netip.Addr
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewStack returns a stack with address addr whose outbound IPv4 packets go
// to send.
func NewStack(addr netip.Addr, mtu int, send func([]byte) error) (*Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	cc := tcpip.CongestionControlOption("cubic")
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		return nil, errString(err.String())
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return nil, errString(err.String())
	}
	// Large buffers, so the inner window never limits a 20-500 Mbit/s cell.
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 16 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 16 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	link := channel.New(1024, uint32(mtu), "")
	st := &Stack{s: s, nic: s.NextNICID(), link: link, addr: addr}
	if err := s.CreateNIC(st.nic, link); err != nil {
		return nil, errString(err.String())
	}
	if err := s.AddProtocolAddress(st.nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(addr.AsSlice()), PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		return nil, errString(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: st.nic}})
	ctx, cancel := context.WithCancel(context.Background())
	st.cancel = cancel
	st.wg.Add(1)
	go func() {
		defer st.wg.Done()
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			_ = send(append([]byte(nil), view.AsSlice()...))
			view.Release()
			pkt.DecRef()
		}
	}()
	return st, nil
}

// Inject delivers an inbound IPv4 packet to the stack.
func (st *Stack) Inject(packet []byte) {
	if len(packet) < header.IPv4MinimumSize || packet[0]>>4 != 4 {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	st.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

// Listen listens for TCP on the stack's address.
func (st *Stack) Listen(port uint16) (net.Listener, error) {
	return gonet.ListenTCP(st.s, tcpip.FullAddress{NIC: st.nic, Addr: tcpip.AddrFromSlice(st.addr.AsSlice()), Port: port}, ipv4.ProtocolNumber)
}

// Dial opens a TCP connection through the stack.
func (st *Stack) Dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return gonet.DialTCPWithBind(ctx, st.s, tcpip.FullAddress{}, tcpip.FullAddress{
		NIC: st.nic, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port(),
	}, ipv4.ProtocolNumber)
}

// Close stops the stack.
func (st *Stack) Close() {
	st.cancel()
	st.wg.Wait()
	st.link.Close()
	st.s.Destroy()
}

type errString string

func (e errString) Error() string { return string(e) }

// stackTUN is a wireguard-go tun.Device whose other side is a Stack: what
// the stack sends, wireguard-go reads and encrypts; what wireguard-go
// decrypts, the stack receives.
type stackTUN struct {
	mtu    int
	out    chan []byte
	stack  *Stack
	events chan tun.Event
	done   chan struct{}
	once   sync.Once
}

// newStackTUN's device reports mtu to wireguard-go; its stack's link has
// stackMTU (an MSS clamp when smaller).
func newStackTUN(addr netip.Addr, mtu, stackMTU int) (*stackTUN, error) {
	t := &stackTUN{mtu: mtu, out: make(chan []byte, 1024), events: make(chan tun.Event, 1), done: make(chan struct{})}
	st, err := NewStack(addr, stackMTU, func(p []byte) error {
		select {
		case t.out <- p:
		case <-t.done:
		default: // a full queue drops, as an interface does
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	t.stack = st
	t.events <- tun.EventUp
	return t, nil
}

func (t *stackTUN) File() *os.File           { return nil }
func (t *stackTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *stackTUN) Name() (string, error)    { return "fieldlab", nil }
func (t *stackTUN) Events() <-chan tun.Event { return t.events }
func (t *stackTUN) BatchSize() int           { return 1 }

func (t *stackTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.out:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.done:
		return 0, os.ErrClosed
	}
}

func (t *stackTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		t.stack.Inject(b[offset:])
	}
	return len(bufs), nil
}

func (t *stackTUN) Close() error {
	t.once.Do(func() {
		close(t.done)
		t.stack.Close()
		close(t.events)
	})
	return nil
}

// TCPStats are the stack's TCP counters (diagnostics).
type TCPStats struct {
	SegmentsSent, Retransmits, FastRetransmit, Timeouts, SACKRecovery uint64
}

// ServerTCPFile and ClientTCPFile are where the helpers write their inner
// stack's TCP counters in the run's result directory.
const (
	ServerTCPFile = "server-tcp.json"
	ClientTCPFile = "client-tcp.json"
)

// WriteTCPStats writes st to dir/name ("" dir: nothing).
func WriteTCPStats(dir, name string, st TCPStats) {
	if dir == "" {
		return
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := filepath.Join(dir, name+".part")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(dir, name))
	}
}

// ReadTCPStats reads dir/name; nil when absent.
func ReadTCPStats(dir, name string) *TCPStats {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil
	}
	var st TCPStats
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	return &st
}

// TCPStats returns the stack's TCP counters.
func (st *Stack) TCPStats() TCPStats {
	t := st.s.Stats().TCP
	return TCPStats{
		SegmentsSent: t.SegmentsSent.Value(), Retransmits: t.Retransmits.Value(),
		FastRetransmit: t.FastRetransmit.Value(), Timeouts: t.Timeouts.Value(), SACKRecovery: t.SACKRecovery.Value(),
	}
}

// TraceTCP prints, every interval until ctx ends, each established TCP
// endpoint's cwnd, ssthresh and smoothed RTT (diagnostics).
func (st *Stack) TraceTCP(ctx context.Context, interval time.Duration, w io.Writer) {
	start := time.Now()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, ep := range st.s.RegisteredEndpoints() {
			e, ok := ep.(tcpip.Endpoint)
			if !ok {
				continue
			}
			var info tcpip.TCPInfoOption
			if err := e.GetSockOpt(&info); err != nil || info.SndCwnd == 0 {
				continue
			}
			fmt.Fprintf(w, "t=%.1fs cwnd=%d ssthresh=%d srtt=%v state=%v cc=%v reorder=%v\n", time.Since(start).Seconds(),
				info.SndCwnd, info.SndSsthresh, info.RTT.Round(time.Millisecond), info.State, info.CcState, info.ReorderSeen)
		}
	}
}
