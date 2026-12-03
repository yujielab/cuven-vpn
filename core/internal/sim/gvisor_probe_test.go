//go:build sim

package sim

import (
	"context"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// netstackOn returns a gVisor stack at addr whose NIC sends through end and is fed from it.
func netstackOn(t *testing.T, ctx context.Context, end *Endpoint, addr tcpip.Address) *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	link := channel.New(256, 1400, "")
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
			_, _ = end.WriteTo(view.AsSlice(), end.RemoteAddr())
			view.Release()
			packet.DecRef()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := end.ReadFrom(buf)
			if err != nil {
				return
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), buf[:n]...))})
			link.InjectInbound(ipv4.ProtocolNumber, packet)
			packet.DecRef()
		}
	}()
	return s
}

// TestSpikeGVisorDurability is the spike gate's TCP half (DESIGN12 §6: "handshake and bulk transfer in the bubble
// with gVisor goroutines blocking durably; else a fluid TCP model calibrated in real time replaces it").
//
// Result (Go 1.26, the vendored gVisor): gVisor's TCP processors park through runtime.gopark with the plain "select"
// wait reason (pkg/sleep, sync.WaitReasonSelect), which synctest does not count as durably blocked, so a bubble with
// a gVisor stack never advances its clock and a dial through a path with any delay never completes. The gate falls
// to its alternative: the fluid TCP model (fluid.go) labels TCP A/B outcomes. This test asserts that finding, so
// that a Go or gVisor change that makes the processors durable fails it and the decision is revisited.
func TestSpikeGVisorDurability(t *testing.T) {
	finished := make(chan string, 1)
	go func() {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			path := NewPath(Impairment{Delay: 20 * time.Millisecond, RateBps: 20e6}, Impairment{Delay: 20 * time.Millisecond, RateBps: 20e6}, 1)
			client := netstackOn(t, ctx, path.Endpoint(0), tcpip.AddrFrom4([4]byte{10, 0, 0, 1}))
			server := netstackOn(t, ctx, path.Endpoint(1), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}))
			ln, err := gonet.ListenTCP(server, tcpip.FullAddress{NIC: 1, Port: 80}, ipv4.ProtocolNumber)
			if err != nil {
				t.Error(err)
				return
			}
			go func() {
				conn, err := ln.Accept()
				if err == nil {
					_, _ = conn.Write(make([]byte, 1<<20))
					_ = conn.Close()
				}
			}()
			conn, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 80}, ipv4.ProtocolNumber)
			if err != nil {
				finished <- "dial: " + err.Error()
				return
			}
			n, _ := io.Copy(io.Discard, conn)
			finished <- "transferred"
			_ = n
		})
	}()
	select {
	case outcome := <-finished:
		t.Fatalf("gVisor ran in the bubble (%s): revisit the spike decision and use gVisor TCP for the A/B labels", outcome)
	case <-time.After(10 * time.Second):
	}
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	if !strings.Contains(string(stacks), "[select, synctest bubble") {
		t.Fatalf("the bubble is stuck, but not on a non-durable select:\n%s", stacks)
	}
	t.Log("gVisor TCP processors park non-durably (select, not select (durable)); the bubble cannot advance: the fluid TCP model stands in")
	// The stuck bubble's goroutines leak until the test binary exits.
}
