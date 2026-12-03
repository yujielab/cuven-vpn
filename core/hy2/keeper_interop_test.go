package hy2_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/hy2"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// itestResolver is the DNS server the app asks through the tunnel. The
	// session sends its queries to a local resolver instead.
	itestResolver = "192.0.2.53:53"
	itestAppAddr  = "198.18.0.1"
)

// itestAnswer is the address the local resolver returns for every query.
var itestAnswer = [4]byte{192, 0, 2, 99}

// TestKeeperOfficialHysteriaInterop runs a Hysteria 2 session at 平衡 against
// the official server (SPEC4 §9.2, C T10): the keeper sends its datagrams,
// the server drops them silently, the session stays up through 40 s without
// other traffic, and DNS through the packet tunnel works before and after.
// Set CUVEN_HYSTERIA_BIN to the official CLI's absolute path.
func TestKeeperOfficialHysteriaInterop(t *testing.T) {
	binary := os.Getenv("CUVEN_HYSTERIA_BIN")
	if binary == "" {
		t.Skip("set CUVEN_HYSTERIA_BIN to run against the upstream Hysteria server")
	}
	server := itestStartHysteria(t, binary)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	session, err := hy2.DialSession(ctx, hy2.Config{
		Address: server.address, Auth: server.auth, ServerName: server.name, RootCAs: server.roots,
		Obfuscation: cover.Balanced,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	resolver := itestStartResolver(t)
	pipe, err := tunnel.OpenRelay(ctx, tunnel.Relay{
		OpenTCP: session.OpenTCP,
		OpenUDP: func() (tunnel.UDPSession, error) {
			udp, err := session.OpenUDP()
			if err != nil {
				return nil, err
			}
			return itestRedirect{UDPSession: udp, from: netip.MustParseAddrPort(itestResolver), to: resolver}, nil
		},
		Done: session.Done(),
	}, tunnel.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	app, nic := itestAppStack(t, pipe)

	t.Run("DNS", func(t *testing.T) { itestLookup(t, app, nic, 1) })
	time.Sleep(time.Second)
	sent := session.Counters().CoverBytesSent
	select {
	case <-session.Done():
		t.Fatal("the idle session ended")
	case <-time.After(40 * time.Second):
	}
	t.Run("keeper datagrams sent", func(t *testing.T) {
		if after := session.Counters().CoverBytesSent; after <= sent {
			t.Fatalf("no keeper datagrams while idle: %d bytes before, %d after", sent, after)
		}
	})
	t.Run("idle session stays up", func(t *testing.T) {
		select {
		case <-session.Done():
			t.Fatal("the session ended")
		default:
		}
		if counters := session.Counters(); counters.CarrierReconnects != 0 {
			t.Fatalf("the idle session reconnected: %+v", counters)
		}
		if carrier := session.Carrier(); carrier != "hy2" {
			t.Fatalf("carrier %q", carrier)
		}
	})
	t.Run("DNS after idle", func(t *testing.T) { itestLookup(t, app, nic, 2) })
}

// itestHysteria is an official Hysteria 2 server on a loopback port.
type itestHysteria struct {
	address, auth, name string
	roots               *x509.CertPool
}

func itestStartHysteria(t *testing.T, binary string) itestHysteria {
	t.Helper()
	server := itestHysteria{auth: "cuven-keeper-fixture", name: "cuven-keeper.test"}
	dir := t.TempDir()
	certFile, keyFile, roots := writeServerCertificate(t, dir, server.name)
	server.roots = roots
	reservation, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.address = reservation.LocalAddr().String()
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "server.yaml")
	config := fmt.Sprintf("listen: %q\ntls:\n  cert: %q\n  key: %q\nauth:\n  type: password\n  password: %q\n",
		server.address, certFile, keyFile, server.auth)
	if err := os.WriteFile(configFile, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	command := exec.CommandContext(ctx, binary, "server", "--config", configFile, "--log-level", "debug", "--disable-update-check")
	command.Stdout, command.Stderr = logFile, logFile
	if err := command.Start(); err != nil {
		cancel()
		logFile.Close()
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = command.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		cancel()
		<-exited
		logFile.Close()
		if t.Failed() {
			log, _ := os.ReadFile(logFile.Name())
			t.Logf("official server output:\n%s", log)
		}
	})

	// The server is ready once it authenticates a client.
	deadline := time.Now().Add(20 * time.Second)
	for {
		attempt, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
		client, err := hy2.Dial(attempt, hy2.Config{Address: server.address, Auth: server.auth, ServerName: server.name, RootCAs: roots})
		stop()
		if err == nil {
			_ = client.Close()
			return server
		}
		select {
		case <-exited:
			t.Fatalf("upstream server exited before authenticating: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("upstream server did not authenticate: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// itestRedirect sends what the app addresses to from to the local address to
// instead, and reports to's replies as from's.
type itestRedirect struct {
	*hy2.UDPSession
	from, to netip.AddrPort
}

func (r itestRedirect) Send(payload []byte, address string) error {
	if target, err := netip.ParseAddrPort(address); err == nil && target == r.from {
		address = r.to.String()
	}
	return r.UDPSession.Send(payload, address)
}

func (r itestRedirect) Receive(ctx context.Context) ([]byte, string, error) {
	payload, source, err := r.UDPSession.Receive(ctx)
	if from, parseErr := netip.ParseAddrPort(source); parseErr == nil &&
		netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) == r.to {
		source = r.from.String()
	}
	return payload, source, err
}

// itestStartResolver answers every A query with itestAnswer.
func itestStartResolver(t *testing.T) netip.AddrPort {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var serving sync.WaitGroup
	t.Cleanup(func() {
		socket.Close()
		serving.Wait()
	})
	serving.Go(func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := socket.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if reply := itestDNSReply(buf[:n]); reply != nil {
				_, _ = socket.WriteToUDPAddrPort(reply, from)
			}
		}
	})
	return socket.LocalAddr().(*net.UDPAddr).AddrPort()
}

// itestDNSQuery is an A query for keeper.cuven.test.
func itestDNSQuery(id uint16) []byte {
	query := binary.BigEndian.AppendUint16(nil, id)
	query = append(query, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0) // RD; one question
	for _, label := range []string{"keeper", "cuven", "test"} {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	return append(query, 0, 0, 1, 0, 1) // root, type A, class IN
}

// itestDNSReply answers a query with one question with one A record.
func itestDNSReply(query []byte) []byte {
	if len(query) < 12 || binary.BigEndian.Uint16(query[4:]) != 1 {
		return nil
	}
	end := 12
	for end < len(query) && query[end] != 0 {
		end += int(query[end]) + 1
	}
	end += 5
	if end > len(query) {
		return nil
	}
	reply := append([]byte(nil), query[:end]...)
	reply[2], reply[3] = 0x81, 0x80 // response, RD, RA
	binary.BigEndian.PutUint16(reply[6:], 1)
	clear(reply[8:12])
	reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	return append(reply, itestAnswer[:]...)
}

// itestLookup resolves keeper.cuven.test through the tunnel.
func itestLookup(t *testing.T, app *stack.Stack, nic tcpip.NICID, id uint16) {
	t.Helper()
	resolver := netip.MustParseAddrPort(itestResolver)
	target := tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(resolver.Addr().AsSlice()), Port: resolver.Port()}
	socket, err := gonet.DialUDP(app, nil, &target, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	query := itestDNSQuery(id)
	reply := make([]byte, 1500)
	for attempt := range 5 {
		if _, err := socket.Write(query); err != nil {
			t.Fatal(err)
		}
		_ = socket.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := socket.Read(reply)
		if err != nil {
			t.Logf("attempt %d: %v", attempt+1, err)
			continue
		}
		got := reply[:n]
		if n < 12+4 || binary.BigEndian.Uint16(got) != id || got[2]&0x80 == 0 || binary.BigEndian.Uint16(got[6:]) != 1 ||
			!bytes.Equal(got[n-4:], itestAnswer[:]) {
			t.Fatalf("unexpected DNS reply of %d bytes", n)
		}
		return
	}
	t.Fatal("no DNS reply through the tunnel")
}

// itestAppStack is the app's side of the packet tunnel: a gVisor stack whose
// packets go through pipe.
func itestAppStack(t *testing.T, pipe *tunnel.Tunnel) (*stack.Stack, tcpip.NICID) {
	t.Helper()
	app := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	link := channel.New(256, 1280, "")
	ctx, cancel := context.WithCancel(context.Background())
	var pumps sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		pumps.Wait()
		link.Close()
		app.Destroy()
	})
	nic := app.NextNICID()
	if err := app.CreateNIC(nic, link); err != nil {
		t.Fatalf("create NIC: %v", err)
	}
	source := netip.MustParseAddr(itestAppAddr)
	if err := app.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(source.AsSlice()), PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add address: %v", err)
	}
	app.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	pumps.Go(func() {
		for ctx.Err() == nil {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			_ = pipe.WritePacket(view.AsSlice())
			view.Release()
			packet.DecRef()
		}
	})
	pumps.Go(func() {
		for ctx.Err() == nil {
			data, err := pipe.ReadPacket(ctx)
			if err != nil {
				return
			}
			if data[0]>>4 != 4 {
				continue
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(ipv4.ProtocolNumber, packet)
			packet.DecRef()
		}
	})
	return app, nic
}
