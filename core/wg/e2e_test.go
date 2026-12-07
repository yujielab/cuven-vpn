package wg_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/wg"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	// e2ePayloadEnvironment holds a CUVEN1 payload printed by
	// "cuvenctl add-client NAME --payload-only".
	e2ePayloadEnvironment = "CUVEN_E2E_PAYLOAD"
	// e2eExpectEnvironment is "connect" (the default) or "revoked".
	e2eExpectEnvironment = "CUVEN_E2E_EXPECT"
	// e2eCarrierEnvironment is "auto" (the default: QUIC first, TCP as the
	// fallback), "https3" or "tcp": the carriers the tunnel may use.
	e2eCarrierEnvironment = "CUVEN_E2E_CARRIER"
	// e2eWantCarrierEnvironment, when "https3" or "tcp", is the carrier the
	// tunnel must use once it is connected.
	e2eWantCarrierEnvironment = "CUVEN_E2E_WANT_CARRIER"
	// e2eObfuscationEnvironment is the obfuscation level, 0 (the default),
	// 1 or 2. At 1 or 2 the relay must grant the same level; at 2 cover from
	// the relay must arrive within e2eCoverWithin.
	e2eObfuscationEnvironment = "CUVEN_E2E_OBFUSCATION"
	// e2eShapingEnvironment is empty or "neural" for the neural size policy.
	e2eShapingEnvironment = "CUVEN_E2E_SHAPING"
	// e2ePQPSKEnvironment, when "1", turns on the post-quantum pre-shared
	// key rotation (I12b): the tunnel opens only after a rotation.
	e2ePQPSKEnvironment = "CUVEN_E2E_PQ_PSK"
	e2eCoverWithin      = 15 * time.Second
	e2eMTU              = 1280
	// e2eRetryFor bounds the retries while the relay restarts after
	// cuvenctl changed its keys.
	e2eRetryFor = 60 * time.Second
	// e2eHoldFileEnvironment names a file: after the connect checks the test
	// holds the tunnel until the file exists, then checks the same tunnel
	// again (another device was revoked meanwhile).
	e2eHoldFileEnvironment = "CUVEN_E2E_HOLD_FILE"
	// e2eHoldFor bounds the wait for the hold file.
	e2eHoldFor = 3 * time.Minute
)

// The server's own tunnel addresses, as scripts/vps/cuven-install.sh
// configures the interface wg-cuven.
var (
	e2eServer4 = netip.MustParseAddr("10.66.66.1")
	e2eServer6 = netip.MustParseAddr("fd66:66::1")
)

// TestVPSEndToEnd checks a server set up by scripts/vps/cuven-install.sh. It
// runs only when CUVEN_E2E_PAYLOAD holds a client payload. It decodes the
// payload, opens the Cuven WG tunnel through the HTTPS/3 relay with the
// payload's pin or server name, pings the server's tunnel addresses and,
// through a userspace TCP/IP stack, fetches the relay's decoy page from the
// server's tunnel address over TCP and TLS.
//
// With CUVEN_E2E_EXPECT=revoked it requires instead that the relay rejects
// the payload's key, as it does after "cuvenctl remove NAME". The relay only
// runs while it has a key, so another client must remain for that check.
//
// CUVEN_E2E_CARRIER, CUVEN_E2E_OBFUSCATION and CUVEN_E2E_SHAPING choose the
// carriers, the obfuscation level and the size policy of the client;
// CUVEN_E2E_WANT_CARRIER names the carrier the connected tunnel must use.
// With CUVEN_E2E_HOLD_FILE the test then holds the tunnel until that file
// exists and requires that the same tunnel still works without a carrier
// reconnect.
func TestVPSEndToEnd(t *testing.T) {
	text := strings.TrimSpace(os.Getenv(e2ePayloadEnvironment))
	if text == "" {
		t.Skip("set " + e2ePayloadEnvironment + " to the payload of a server installed by scripts/vps to run this test")
	}
	payload, err := cuvenpayload.Decode(text)
	if err != nil {
		// Decode errors never contain field values.
		t.Fatalf("decode %s: %v", e2ePayloadEnvironment, err)
	}
	config, err := e2eConfig(payload)
	if err != nil {
		t.Fatal(err)
	}
	options, err := e2eOptionsFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	options.apply(&config)
	// Payload.String leaves out the secret keys.
	t.Logf("payload: %v", payload)

	switch expect := os.Getenv(e2eExpectEnvironment); expect {
	case "", "connect":
		testE2EConnect(t, payload, config, options)
	case "revoked":
		testE2ERevoked(t, config)
	default:
		t.Fatalf("%s must be connect or revoked, not %q", e2eExpectEnvironment, expect)
	}
}

// e2eConfig maps a payload to the client configuration the app uses.
func e2eConfig(p cuvenpayload.Payload) (wg.Config, error) {
	config := wg.Config{
		Endpoint:      net.JoinHostPort(p.Host, strconv.Itoa(p.Port)),
		PrivateKey:    p.PrivateKey,
		PeerPublicKey: p.PeerPublicKey,
		PresharedKey:  p.PresharedKey,
		TransportKey:  p.RelayKey,
		HTTPS3:        true,
		ServerName:    p.ServerName,
	}
	if p.CertificatePin != "" {
		pin, err := hex.DecodeString(p.CertificatePin)
		if err != nil {
			return config, errors.New("payload pin is not hexadecimal")
		}
		config.CertificatePin = pin
	}
	return config, nil
}

// e2eOptions are the test's settings from the CUVEN_E2E_* variables.
type e2eOptions struct {
	carriers    []wg.Carrier
	wantCarrier string
	obfuscation cover.Level
	neural      *shaping.Neural
	pqPSK       bool
}

func e2eOptionsFromEnvironment() (e2eOptions, error) {
	var options e2eOptions
	switch carrier := os.Getenv(e2eCarrierEnvironment); carrier {
	case "", "auto":
	case "https3":
		options.carriers = []wg.Carrier{wg.CarrierHTTPS3}
	case "tcp":
		options.carriers = []wg.Carrier{wg.CarrierTCP}
	default:
		return options, fmt.Errorf("%s must be auto, https3 or tcp, not %q", e2eCarrierEnvironment, carrier)
	}
	switch want := os.Getenv(e2eWantCarrierEnvironment); want {
	case "", "https3", "tcp":
		options.wantCarrier = want
	default:
		return options, fmt.Errorf("%s must be empty, https3 or tcp, not %q", e2eWantCarrierEnvironment, want)
	}
	switch level := os.Getenv(e2eObfuscationEnvironment); level {
	case "", "0":
		options.obfuscation = cover.Off
	case "1":
		options.obfuscation = cover.Balanced
	case "2":
		options.obfuscation = cover.Strong
	default:
		return options, fmt.Errorf("%s must be 0, 1 or 2, not %q", e2eObfuscationEnvironment, level)
	}
	switch pq := os.Getenv(e2ePQPSKEnvironment); pq {
	case "", "0":
	case "1":
		options.pqPSK = true
	default:
		return options, fmt.Errorf("%s must be 0 or 1, not %q", e2ePQPSKEnvironment, pq)
	}
	switch policy := os.Getenv(e2eShapingEnvironment); policy {
	case "":
	case "neural":
		neural, err := shaping.NewNeural()
		if err != nil {
			return options, fmt.Errorf("load the neural size policy: %w", err)
		}
		options.neural = neural
	default:
		return options, fmt.Errorf("%s must be empty or neural, not %q", e2eShapingEnvironment, policy)
	}
	return options, nil
}

func (options e2eOptions) apply(config *wg.Config) {
	config.Carriers = options.carriers
	config.Obfuscation = options.obfuscation
	config.PQPresharedKeyRotation = options.pqPSK
	if options.neural != nil {
		config.SizePolicy = options.neural
	}
}

func testE2EConnect(t *testing.T, payload cuvenpayload.Payload, config wg.Config, options e2eOptions) {
	timeout := 3 * time.Minute
	holdFile := os.Getenv(e2eHoldFileEnvironment)
	if holdFile != "" {
		timeout += e2eHoldFor + time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	tunnel := openE2ETunnel(t, ctx, config)
	defer tunnel.Close()
	t.Logf("connected over the %q carrier; the relay granted cover level %d", tunnel.Carrier(), tunnel.RelayCoverLevel())
	if options.wantCarrier != "" {
		t.Run("carrier", func(t *testing.T) {
			if carrier := tunnel.Carrier(); carrier != options.wantCarrier {
				t.Fatalf("connected over %q, want %q", carrier, options.wantCarrier)
			}
		})
	}
	if options.obfuscation != cover.Off {
		t.Run("obfuscation", func(t *testing.T) {
			if granted := tunnel.RelayCoverLevel(); granted != options.obfuscation {
				t.Fatalf("the relay granted cover level %d, want %d", granted, options.obfuscation)
			}
			if options.obfuscation != cover.Strong {
				return
			}
			deadline := time.Now().Add(e2eCoverWithin)
			for tunnel.Counters().CoverBytesReceived <= 0 {
				if time.Now().After(deadline) {
					t.Fatalf("no cover from the relay within %v", e2eCoverWithin)
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}

	var source4, source6 netip.Addr
	for _, address := range payload.Addresses {
		prefix := netip.MustParsePrefix(address)
		if prefix.Addr().Is4() {
			source4 = prefix.Addr()
		} else {
			source6 = prefix.Addr()
		}
	}
	if !source4.IsValid() {
		t.Fatal("the payload has no IPv4 tunnel address")
	}
	t.Run("ping IPv4", func(t *testing.T) {
		pingThroughTunnel(t, ctx, tunnel, source4, e2eServer4)
	})
	if source6.IsValid() {
		t.Run("ping IPv6", func(t *testing.T) {
			pingThroughTunnel(t, ctx, tunnel, source6, e2eServer6)
		})
	}
	t.Run("TCP and TLS", func(t *testing.T) {
		target := netip.AddrPortFrom(e2eServer4, uint16(payload.Port))
		connection := dialThroughTunnel(t, ctx, tunnel, source4, target)
		fetchDecoy(t, connection, payload)
	})
	if holdFile != "" {
		holdE2ETunnel(t, ctx, tunnel, payload, source4, holdFile)
	}
	counters := tunnel.Counters()
	t.Logf("carrier %q; %d carrier reconnects, %d fallbacks; cover bytes %d sent, %d received",
		tunnel.Carrier(), counters.CarrierReconnects, counters.CarrierFallbacks, counters.CoverBytesSent, counters.CoverBytesReceived)
	if options.neural != nil {
		t.Logf("the neural size policy fell back %d times", options.neural.Fallbacks())
	}
}

// holdE2ETunnel waits until holdFile exists, then checks the same tunnel
// again: it must still be up, without a carrier reconnect.
func holdE2ETunnel(t *testing.T, ctx context.Context, tunnel *wg.Tunnel, payload cuvenpayload.Payload, source netip.Addr, holdFile string) {
	t.Log("holding the tunnel")
	deadline := time.Now().Add(e2eHoldFor)
	for {
		if _, err := os.Stat(holdFile); err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatalf("%s did not appear within %v", holdFile, e2eHoldFor)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Give the relay's key reload time to act on this tunnel if it were to.
	time.Sleep(3 * time.Second)
	t.Run("held ping IPv4", func(t *testing.T) {
		pingThroughTunnel(t, ctx, tunnel, source, e2eServer4)
	})
	t.Run("held TCP and TLS", func(t *testing.T) {
		target := netip.AddrPortFrom(e2eServer4, uint16(payload.Port))
		connection := dialThroughTunnel(t, ctx, tunnel, source, target)
		fetchDecoy(t, connection, payload)
	})
	select {
	case <-tunnel.Done():
		t.Fatal("the held tunnel ended")
	default:
	}
	if reconnects := tunnel.Counters().CarrierReconnects; reconnects != 0 {
		t.Fatalf("the held tunnel reconnected its carrier %d times", reconnects)
	}
}

// openE2ETunnel retries while the relay restarts. ctx bounds the tunnel's
// lifetime; wg.Open bounds each attempt itself.
func openE2ETunnel(t *testing.T, ctx context.Context, config wg.Config) *wg.Tunnel {
	t.Helper()
	deadline := time.Now().Add(e2eRetryFor)
	for attempt := 1; ; attempt++ {
		tunnel, err := wg.Open(ctx, config, e2eMTU)
		if err == nil {
			return tunnel
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatalf("open the Cuven WG tunnel: %v", err)
		}
		t.Logf("attempt %d: %s; retrying", attempt, oneLine(err))
		time.Sleep(2 * time.Second)
	}
}

func testE2ERevoked(t *testing.T, config wg.Config) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	deadline := time.Now().Add(e2eRetryFor)
	for attempt := 1; ; attempt++ {
		tunnel, err := wg.Open(ctx, config, e2eMTU)
		if err == nil {
			tunnel.Close()
			t.Fatal("the relay accepted the revoked payload")
		}
		// The carrier paths derive from the key, so a relay without the
		// key answers HTTP/3 with its decoy and the TCP carrier's request
		// with 404.
		if errors.Is(err, wg.ErrRelayRejected) {
			t.Logf("revoked as expected: %v", err)
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatalf("wanted the relay to reject the revoked key, got: %v", err)
		}
		t.Logf("attempt %d: %s; retrying", attempt, oneLine(err))
		time.Sleep(2 * time.Second)
	}
}

// pingThroughTunnel sends ICMP echo requests until the server answers one.
func pingThroughTunnel(t *testing.T, ctx context.Context, tunnel *wg.Tunnel, source, destination netip.Addr) {
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	id := binary.BigEndian.Uint16(random[:])
	deadline := time.Now().Add(20 * time.Second)
	for sequence := uint16(1); time.Now().Before(deadline); sequence++ {
		if err := tunnel.WritePacket(echoRequest(source, destination, id, sequence)); err != nil {
			t.Fatalf("send echo request: %v", err)
		}
		wait, cancel := context.WithTimeout(ctx, time.Second)
		for {
			packet, err := tunnel.ReadPacket(wait)
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				break
			}
			if err != nil {
				cancel()
				t.Fatalf("read from the tunnel: %v", err)
			}
			if isEchoReply(packet, destination, source, id) {
				cancel()
				t.Logf("%s answered echo request %d", destination, sequence)
				return
			}
		}
		cancel()
	}
	t.Fatalf("%s did not answer ICMP echo requests through the tunnel", destination)
}

const echoData = "cuven-e2e"

// echoRequest returns an IPv4 or IPv6 packet holding an ICMP echo request.
func echoRequest(source, destination netip.Addr, id, sequence uint16) []byte {
	message := make([]byte, 8+len(echoData))
	binary.BigEndian.PutUint16(message[4:], id)
	binary.BigEndian.PutUint16(message[6:], sequence)
	copy(message[8:], echoData)
	if source.Is4() {
		message[0] = 8 // echo request
		binary.BigEndian.PutUint16(message[2:], internetChecksum(message, 0))
		packet := make([]byte, 20, 20+len(message))
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:], uint16(20+len(message)))
		packet[8] = 64 // TTL
		packet[9] = 1  // ICMP
		copy(packet[12:16], source.AsSlice())
		copy(packet[16:20], destination.AsSlice())
		binary.BigEndian.PutUint16(packet[10:], internetChecksum(packet, 0))
		return append(packet, message...)
	}
	message[0] = 128 // echo request
	binary.BigEndian.PutUint16(message[2:], internetChecksum(message, pseudoHeaderSum(source, destination, len(message))))
	packet := make([]byte, 40, 40+len(message))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:], uint16(len(message)))
	packet[6] = 58 // ICMPv6
	packet[7] = 64 // hop limit
	copy(packet[8:24], source.AsSlice())
	copy(packet[24:40], destination.AsSlice())
	return append(packet, message...)
}

// isEchoReply reports whether packet is an ICMP echo reply from source to
// destination with the given identifier.
func isEchoReply(packet []byte, source, destination netip.Addr, id uint16) bool {
	var message []byte
	var replyType byte
	switch {
	case source.Is4() && len(packet) >= 20 && packet[0]>>4 == 4 && packet[9] == 1:
		headerLength := int(packet[0]&0x0f) * 4
		if headerLength < 20 || len(packet) < headerLength+8 ||
			netip.AddrFrom4([4]byte(packet[12:16])) != source || netip.AddrFrom4([4]byte(packet[16:20])) != destination {
			return false
		}
		message, replyType = packet[headerLength:], 0
	case source.Is6() && len(packet) >= 48 && packet[0]>>4 == 6 && packet[6] == 58:
		if netip.AddrFrom16([16]byte(packet[8:24])) != source || netip.AddrFrom16([16]byte(packet[24:40])) != destination {
			return false
		}
		message, replyType = packet[40:], 129
	default:
		return false
	}
	return message[0] == replyType && binary.BigEndian.Uint16(message[4:]) == id &&
		strings.HasPrefix(string(message[8:]), echoData)
}

func pseudoHeaderSum(source, destination netip.Addr, length int) uint32 {
	var sum uint32
	for _, address := range [][]byte{source.AsSlice(), destination.AsSlice()} {
		for i := 0; i < len(address); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(address[i:]))
		}
	}
	return sum + uint32(length) + 58
}

func internetChecksum(data []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// TestE2EEchoPackets checks the hand-built echo packets of the end-to-end
// test against gVisor's checksum code, so the IPv6 path is covered on hosts
// without IPv6.
func TestE2EEchoPackets(t *testing.T) {
	for _, test := range []struct{ source, destination string }{
		{"10.66.66.2", "10.66.66.1"},
		{"fd66:66::2", "fd66:66::1"},
	} {
		source, destination := netip.MustParseAddr(test.source), netip.MustParseAddr(test.destination)
		packet := echoRequest(source, destination, 0x1234, 7)
		var message []byte
		if source.Is4() {
			ip := header.IPv4(packet)
			if !ip.IsValid(len(packet)) || !ip.IsChecksumValid() || ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) {
				t.Fatalf("invalid IPv4 header %x", packet[:20])
			}
			message = packet[ip.HeaderLength():]
			if checksum.Checksum(message, 0) != 0xffff {
				t.Fatal("wrong ICMPv4 checksum")
			}
		} else {
			ip := header.IPv6(packet)
			if !ip.IsValid(len(packet)) || ip.TransportProtocol() != header.ICMPv6ProtocolNumber {
				t.Fatalf("invalid IPv6 header %x", packet[:40])
			}
			message = packet[header.IPv6MinimumSize:]
			pseudo := header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber,
				tcpip.AddrFromSlice(source.AsSlice()), tcpip.AddrFromSlice(destination.AsSlice()), uint16(len(message)))
			if checksum.Combine(pseudo, checksum.Checksum(message, 0)) != 0xffff {
				t.Fatal("wrong ICMPv6 checksum")
			}
		}

		// Turn the request into the server's reply and recognise it.
		reply := slices.Clone(packet)
		if source.Is4() {
			copy(reply[12:16], destination.AsSlice())
			copy(reply[16:20], source.AsSlice())
			reply[len(reply)-len(message)] = 0
		} else {
			copy(reply[8:24], destination.AsSlice())
			copy(reply[24:40], source.AsSlice())
			reply[len(reply)-len(message)] = 129
		}
		if !isEchoReply(reply, destination, source, 0x1234) {
			t.Fatalf("%s reply not recognised", test.source)
		}
		if isEchoReply(reply, destination, source, 0x1235) || isEchoReply(packet, destination, source, 0x1234) {
			t.Fatalf("%s: wrong identifier or a request accepted as a reply", test.source)
		}
	}
}

// dialThroughTunnel opens a TCP connection to target with a gVisor network
// stack whose packets go through the tunnel.
func dialThroughTunnel(t *testing.T, ctx context.Context, tunnel *wg.Tunnel, source netip.Addr, target netip.AddrPort) net.Conn {
	t.Helper()
	protocol, route := ipv4.ProtocolNumber, header.IPv4EmptySubnet
	if source.Is6() {
		protocol, route = ipv6.ProtocolNumber, header.IPv6EmptySubnet
	}
	network := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	link := channel.New(256, e2eMTU, "")
	pumpContext, stopPumps := context.WithCancel(ctx)
	var pumps sync.WaitGroup
	t.Cleanup(func() {
		stopPumps()
		pumps.Wait()
		link.Close()
		network.Destroy()
	})
	nic := network.NextNICID()
	if err := network.CreateNIC(nic, link); err != nil {
		t.Fatalf("create NIC: %v", err)
	}
	if err := network.AddProtocolAddress(nic, tcpip.ProtocolAddress{
		Protocol:          protocol,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(source.AsSlice()), PrefixLen: source.BitLen()},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add address: %v", err)
	}
	network.SetRouteTable([]tcpip.Route{{Destination: route, NIC: nic}})

	pumps.Go(func() {
		for pumpContext.Err() == nil {
			packet := link.ReadContext(pumpContext)
			if packet == nil {
				return
			}
			view := packet.ToView()
			_ = tunnel.WritePacket(view.AsSlice())
			view.Release()
			packet.DecRef()
		}
	})
	pumps.Go(func() {
		for pumpContext.Err() == nil {
			data, err := tunnel.ReadPacket(pumpContext)
			if err != nil {
				return
			}
			if data[0]>>4 == 4 && protocol != ipv4.ProtocolNumber || data[0]>>4 == 6 && protocol != ipv6.ProtocolNumber {
				continue
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(protocol, packet)
			packet.DecRef()
		}
	})

	dialContext, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	connection, err := gonet.DialTCPWithBind(dialContext, network, tcpip.FullAddress{},
		tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(target.Addr().AsSlice()), Port: target.Port()}, protocol)
	if err != nil {
		t.Fatalf("TCP to %s through the tunnel: %v", target, err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

// fetchDecoy completes a TLS handshake with the relay's TCP decoy and reads
// its answer to an HTTP request. The certificate is checked the way the
// payload says: by pin, or by server name against the system roots.
func fetchDecoy(t *testing.T, connection net.Conn, payload cuvenpayload.Payload) {
	t.Helper()
	config := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: payload.ServerName, NextProtos: []string{"http/1.1"}}
	if payload.CertificatePin != "" {
		want, err := hex.DecodeString(payload.CertificatePin)
		if err != nil {
			t.Fatal(err)
		}
		// The pin alone authenticates the self-signed certificate.
		config.InsecureSkipVerify = true
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			digest := sha256.Sum256(state.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(digest[:], want) != 1 {
				return errors.New("certificate does not match the payload's pin")
			}
			return nil
		}
	}
	_ = connection.SetDeadline(time.Now().Add(20 * time.Second))
	session := tls.Client(connection, config)
	if err := session.Handshake(); err != nil {
		t.Fatalf("TLS handshake with the relay through the tunnel: %v", err)
	}
	host := payload.ServerName
	if host == "" {
		host = e2eServer4.String()
	}
	if _, err := fmt.Fprintf(session, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(session), nil)
	if err != nil {
		t.Fatalf("read the decoy's HTTP response: %v", err)
	}
	response.Body.Close()
	t.Logf("the relay's decoy answered %s over TLS through the tunnel", response.Status)
}

// oneLine is err's message on one line: an errors.Join message spans lines, and scripts/vps/test/pq-chaos.sh greps
// for the whole "attempt N: ...; retrying" line.
func oneLine(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", "; ")
}
