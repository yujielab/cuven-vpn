//go:build sim

package sim

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The gVisor arm of TestLossRC: the same stack and path, in real time (gVisor cannot run in a synctest bubble, see
// TestSpikeGVisorDurability), with gVisor's TCP (CUBIC with HyStart, SACK, RACK, buffer auto-tuning) as the inner
// endpoints in place of the model. Run: SIM_LOSS=0.03 go test -tags sim -run TestLossGVisor ./internal/sim -v
// (SIM_ARMS, SIM_DIRS, SIM_N, SIM_SECS as TestLossRC).

// innerStack is a gVisor stack at addr whose NIC writes through write and is fed by read.
func innerStack(t *testing.T, ctx context.Context, addr tcpip.Address, write func([]byte) error,
	read func(context.Context) ([]byte, error)) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	cc := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)
	link := channel.New(1024, 1280, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatalf("NIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		t.Fatalf("address: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	go func() {
		for {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			_ = write(append([]byte(nil), view.AsSlice()...))
			view.Release()
			packet.DecRef()
		}
	}()
	go func() {
		for {
			p, err := read(ctx)
			if err != nil {
				return
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
			link.InjectInbound(ipv4.ProtocolNumber, packet)
			packet.DecRef()
		}
	}()
	return s
}

// gvisorLossCell runs one bulk transfer for secs seconds after a warm-up and returns the goodput in Mbit/s
// counted over the window (the receiver's bytes between the window's start and end).
func gvisorLossCell(t *testing.T, arm, dir string, loss float64, secs int, seed uint64) float64 {
	relayOpt, reset := lossArm(arm)
	defer reset()
	imp := Impairment{RateBps: 20e6, Delay: time.Duration(envInt("SIM_OWD_MS", 40)) * time.Millisecond, Loss: loss, Overhead: 28}
	path := NewPath(imp, imp, seed)
	defer func() {
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
	}()
	st, err := StartStackWith(path, StackOptions{Relay: relayOpt})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer st.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cAddr, sAddr := tcpip.AddrFrom4(clientInner.As4()), tcpip.AddrFrom4(serverInner.As4())
	cs := innerStack(t, ctx, cAddr, st.Client.WritePacket, st.Client.ReadPacket)
	ss := innerStack(t, ctx, sAddr, st.srvTUN.inject, st.srvTUN.receive)
	defer cs.Close()
	defer ss.Close()
	ln, err := gonet.ListenTCP(ss, tcpip.FullAddress{NIC: 1, Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var received atomic.Int64
	stop := make(chan struct{})
	bulk := func(c io.ReadWriteCloser, send bool) {
		defer c.Close()
		buf := make([]byte, 64<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if send {
				if _, err := c.Write(buf); err != nil {
					return
				}
			} else {
				n, err := c.Read(buf)
				received.Add(int64(n))
				if err != nil {
					return
				}
			}
		}
	}
	accepted := make(chan io.ReadWriteCloser, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	// Warm-up: a small exchange until the WireGuard handshake is done (a lost reply costs its 5 s retry).
	dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := gonet.DialContextTCP(dctx, cs, tcpip.FullAddress{NIC: 1, Addr: sAddr, Port: 80}, ipv4.ProtocolNumber)
	dcancel()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server := <-accepted
	if dir == "up" {
		go bulk(conn, true)
		go bulk(server, false)
	} else {
		go bulk(server, true)
		go bulk(conn, false)
	}
	time.Sleep(time.Duration(secs) * time.Second)
	n := received.Load()
	close(stop)
	_ = conn.Close()
	_ = server.Close()
	return float64(n*8) / float64(secs) / 1e6
}

func TestLossGVisor(t *testing.T) {
	if os.Getenv("SIM_LOSS") == "" {
		t.Skip("set SIM_LOSS")
	}
	if p := os.Getenv("SIM_DEBUG"); p != "" {
		wg.LabReliableDebug(p)
		cuventransport.SetLabReliableDebug(p)
	}
	n, secs := envInt("SIM_N", 3), envInt("SIM_SECS", 20)
	for _, ls := range envList("SIM_LOSS", "0.03") {
		loss, err := strconv.ParseFloat(ls, 64)
		if err != nil {
			t.Fatal(err)
		}
		// The limit at the 1280-byte inner MTU: 1240 payload bytes (40 of IPv4 and TCP headers; gVisor sends no
		// timestamps by default) in 1280 + 32 (WireGuard) + ~60 (envelope and QUIC) + 28 (IP, UDP), times (1−p).
		limit := 20 * 1240.0 / (1280 + 32 + 60 + 28) * (1 - loss)
		for _, dir := range envList("SIM_DIRS", "up,down") {
			for _, arm := range envList("SIM_ARMS", "plain,rc") {
				var vals []float64
				for i := range n {
					v := gvisorLossCell(t, arm, dir, loss, secs, uint64(1000+i))
					vals = append(vals, v)
					t.Logf("run loss=%.2f dir=%s arm=%s seed=%d: %.2f Mbit/s", loss, dir, arm, 1000+i, v)
				}
				m, sd := meanSD(vals)
				fmt.Printf("GVCELL loss=%.2f dir=%-4s arm=%-12s n=%d mean=%.2f sd=%.2f min=%.2f limit=%.2f (%.0f%%)\n",
					loss, dir, arm, n, m, sd, minOf(vals), limit, 100*m/limit)
			}
		}
	}
}
