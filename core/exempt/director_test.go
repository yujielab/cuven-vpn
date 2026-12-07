package exempt

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

var (
	testResolver = netip.MustParseAddr("198.19.255.7")
	testUpstream = netip.MustParseAddr("1.1.1.1")
	testClient   = netip.MustParseAddrPort("172.16.0.2:53000")
)

type fakeSink struct {
	mu        sync.Mutex
	engine    [][]byte
	forwarded [][]byte
}

func (s *fakeSink) sink() *Sink {
	return &Sink{
		Write: func(packets [][]byte) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, p := range packets {
				s.engine = append(s.engine, append([]byte(nil), p...))
			}
			return nil
		},
		WriteForwardedDNS: func(packets [][]byte) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, p := range packets {
				s.forwarded = append(s.forwarded, append([]byte(nil), p...))
			}
			return nil
		},
	}
}

func (s *fakeSink) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.engine), len(s.forwarded)
}

func newTestDirector(t *testing.T, system func(context.Context, string) ([]netip.Addr, error)) (*Director, *fakeSink) {
	t.Helper()
	d, err := New(Config{Resolver: testResolver, Upstream: []netip.Addr{testUpstream}, TunnelIPv4: true, MTU: 1280}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	d.resolver.lookupSystem = system
	d.resolver.lookupDirect = func(context.Context, netip.Addr, string) ([]netip.Addr, time.Duration, error) {
		return nil, 0, errNoAnswer
	}
	if n := d.SetRules([]names.Rule{{Domain: "exempt-test.com"}}, 7); n != 1 {
		t.Fatalf("SetRules kept %d rules", n)
	}
	sink := &fakeSink{}
	d.Attach(sink.sink())
	return d, sink
}

func publicAnswer(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

func dnsQueryPacket(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	message, err := buildQuery(0x1234, dnsmessage.MustNewName(name+"."), qtype)
	if err != nil {
		t.Fatal(err)
	}
	return buildUDP(testClient, netip.AddrPortFrom(testResolver, 53), message)
}

func readReply(t *testing.T, d *Director) (ipv4Packet, *dnsmessage.Parser, dnsmessage.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	packet, err := d.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	p, ok := parseIPv4(packet)
	if !ok || p.src != testResolver || p.srcPort != 53 || netip.AddrPortFrom(p.dst, p.dstPort) != testClient {
		t.Fatalf("reply addressed wrongly: %+v", p)
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(p.payload)
	if err != nil || header.ID != 0x1234 || !header.Response {
		t.Fatalf("bad reply header %+v %v", header, err)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	return p, &parser, header
}

func TestExemptNameGetsPoolAddress(t *testing.T) {
	d, sink := newTestDirector(t, publicAnswer)
	if err := d.WritePackets([][]byte{dnsQueryPacket(t, "api.exempt-test.com", dnsmessage.TypeA)}); err != nil {
		t.Fatal(err)
	}
	_, parser, header := readReply(t, d)
	if header.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("rcode %v", header.RCode)
	}
	answer, err := parser.AnswerHeader()
	if err != nil || answer.Type != dnsmessage.TypeA || answer.TTL != syntheticTTL {
		t.Fatalf("answer %+v %v", answer, err)
	}
	record, _ := parser.AResource()
	addr := netip.AddrFrom4(record.A)
	if !IsPoolAddress(addr) {
		t.Fatalf("answer %v is not a pool address", addr)
	}
	if name, _, _, ok := d.pool.Lookup(addr); !ok || name != "api.exempt-test.com" {
		t.Fatalf("pool maps %v to %q", addr, name)
	}
	if engine, forwarded := sink.counts(); engine != 0 || forwarded != 0 {
		t.Fatalf("exempt query reached the engine: %d %d", engine, forwarded)
	}
	// A second query is answered from the table with the same address.
	if err := d.WritePackets([][]byte{dnsQueryPacket(t, "api.exempt-test.com", dnsmessage.TypeA)}); err != nil {
		t.Fatal(err)
	}
	_, parser, _ = readReply(t, d)
	parser.AnswerHeader()
	again, _ := parser.AResource()
	if netip.AddrFrom4(again.A) != addr {
		t.Fatal("address changed")
	}
}

func TestSuppressedTypesGetNoData(t *testing.T) {
	d, _ := newTestDirector(t, publicAnswer)
	for _, qtype := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.Type(65), dnsmessage.Type(64)} {
		if err := d.WritePackets([][]byte{dnsQueryPacket(t, "exempt-test.com", qtype)}); err != nil {
			t.Fatal(err)
		}
		_, parser, header := readReply(t, d)
		if header.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("rcode %v", header.RCode)
		}
		if _, err := parser.AnswerHeader(); err != dnsmessage.ErrSectionDone {
			t.Fatalf("type %v got an answer", qtype)
		}
		if err := parser.SkipAllAnswers(); err != nil {
			t.Fatal(err)
		}
		authority, err := parser.AuthorityHeader()
		if err != nil || authority.Type != dnsmessage.TypeSOA {
			t.Fatalf("missing SOA: %+v %v", authority, err)
		}
	}
}

func TestNonExemptQueryIsForwardedAndReplyRewritten(t *testing.T) {
	d, sink := newTestDirector(t, publicAnswer)
	query := dnsQueryPacket(t, "other-site.com", dnsmessage.TypeA)
	if err := d.WritePackets([][]byte{query}); err != nil {
		t.Fatal(err)
	}
	if _, forwarded := sink.counts(); forwarded != 1 {
		t.Fatalf("forwarded %d", forwarded)
	}
	out, ok := parseIPv4(sink.forwarded[0])
	if !ok || out.dst != testUpstream || out.src != testClient.Addr() || out.dstPort != 53 {
		t.Fatalf("forwarded packet %+v", out)
	}
	assertChecksums(t, sink.forwarded[0])
	// The upstream answer is rewritten to come from the resolver.
	reply := buildUDP(netip.AddrPortFrom(testUpstream, 53), testClient, out.payload)
	d.RewriteInbound(reply)
	in, _ := parseIPv4(reply)
	if in.src != testResolver {
		t.Fatalf("reply source %v", in.src)
	}
	assertChecksums(t, reply)
	// An answer from the same server to a port nobody forwarded is left alone (an app's own DNS).
	other := buildUDP(netip.AddrPortFrom(testUpstream, 53), netip.MustParseAddrPort("172.16.0.2:40000"), out.payload)
	d.RewriteInbound(other)
	if p, _ := parseIPv4(other); p.src != testUpstream {
		t.Fatal("unrelated reply rewritten")
	}
}

func TestNoEngineDropsNonExemptButAnswersExempt(t *testing.T) {
	d, sink := newTestDirector(t, publicAnswer)
	d.Attach(nil)
	plain := buildUDP(testClient, netip.MustParseAddrPort("93.184.216.34:443"), []byte("x"))
	err := d.WritePackets([][]byte{dnsQueryPacket(t, "other-site.com", dnsmessage.TypeA), plain})
	if err != nil {
		t.Fatal(err)
	}
	if engine, forwarded := sink.counts(); engine != 0 || forwarded != 0 {
		t.Fatal("packets left while no engine was attached")
	}
	if packet := d.TryReadPacket(); packet != nil {
		t.Fatal("non-exempt query was answered while blocking")
	}
	if err := d.WritePackets([][]byte{dnsQueryPacket(t, "exempt-test.com", dnsmessage.TypeA)}); err != nil {
		t.Fatal(err)
	}
	if _, _, header := readReply(t, d); header.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("exempt query not answered while blocking: %v", header.RCode)
	}
}

func TestRebindingAnswerIsNotExempt(t *testing.T) {
	d, sink := newTestDirector(t, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	})
	if err := d.WritePackets([][]byte{dnsQueryPacket(t, "exempt-test.com", dnsmessage.TypeA)}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, forwarded := sink.counts(); forwarded == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("private answer was not sent upstream through the tunnel")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d.pool.Len() != 0 {
		t.Fatal("a private answer got a pool address")
	}
}

func TestEngineTrafficAndFamilies(t *testing.T) {
	d, sink := newTestDirector(t, publicAnswer)
	v4 := buildUDP(testClient, netip.MustParseAddrPort("93.184.216.34:443"), []byte("x"))
	v6 := make([]byte, 48)
	v6[0] = 0x60
	if err := d.WritePackets([][]byte{v4, v6}); err != nil {
		t.Fatal(err)
	}
	if engine, _ := sink.counts(); engine != 1 {
		t.Fatalf("engine got %d packets, want only the IPv4 one", engine)
	}
}

func TestPoolUDPPolicy(t *testing.T) {
	d, sink := newTestDirector(t, publicAnswer)
	addr, _ := d.pool.Assign("exempt-test.com", []netip.Addr{netip.MustParseAddr("93.184.216.34")}, time.Minute)
	quic := buildUDP(testClient, netip.AddrPortFrom(addr, 443), []byte{0xc0, 0, 0, 0, 1})
	if err := d.WritePackets([][]byte{quic}); err != nil {
		t.Fatal(err)
	}
	icmp := d.TryReadPacket()
	if len(icmp) < 28 || icmp[9] != protoICMP || icmp[20] != 3 || icmp[21] != 3 {
		t.Fatalf("QUIC to the pool did not get port unreachable: %x", icmp)
	}
	stun := make([]byte, 20)
	stun[4], stun[5], stun[6], stun[7] = 0x21, 0x12, 0xa4, 0x42
	if err := d.WritePackets([][]byte{buildUDP(testClient, netip.AddrPortFrom(addr, 19302), stun)}); err != nil {
		t.Fatal(err)
	}
	if engine, forwarded := sink.counts(); engine != 0 || forwarded != 0 {
		t.Fatal("pool traffic reached the engine")
	}
}

func TestRuleChangeRevokesMappings(t *testing.T) {
	d, _ := newTestDirector(t, publicAnswer)
	addr, _ := d.pool.Assign("exempt-test.com", []netip.Addr{netip.MustParseAddr("93.184.216.34")}, time.Minute)
	closer := &countingCloser{}
	if !d.pool.Track(addr, closer) {
		t.Fatal("track failed")
	}
	d.SetRules([]names.Rule{{Domain: "something-else.com"}}, 8)
	if _, _, _, ok := d.pool.Lookup(addr); ok {
		t.Fatal("mapping survived its rule")
	}
	if closer.n != 1 {
		t.Fatal("live flow not reset")
	}
	if d.Revision() != 8 {
		t.Fatal("revision not stored")
	}
}

func TestSetRulesDropsInvalidRules(t *testing.T) {
	d, _ := newTestDirector(t, publicAnswer)
	n := d.SetRules([]names.Rule{{Domain: "com"}, {Domain: "printer.local"}, {Domain: "dns.google", Exact: true}, {Domain: "ok-site.com"}}, 9)
	if n != 1 || !d.match("www.ok-site.com") || d.match("printer.local") {
		t.Fatalf("SetRules kept %d rules", n)
	}
}

type countingCloser struct{ n int }

func (c *countingCloser) Close() error { c.n++; return nil }

func assertChecksums(t *testing.T, packet []byte) {
	t.Helper()
	copied := append([]byte(nil), packet...)
	fixChecksums(copied)
	if string(copied) != string(packet) {
		t.Fatal("checksums are not valid")
	}
}

func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		conn := tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		_ = conn.Handshake()
	}()
	buf := make([]byte, 16<<10)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
	return buf[:n]
}

func TestGuardClassify(t *testing.T) {
	allowed := func(name string) bool { return name == "exempt-test.com" || name == "www.exempt-test.com" }
	hello := clientHello(t, "www.exempt-test.com")
	if v := classify(hello, allowed); v != verdictPass {
		t.Fatalf("matching SNI: %v", v)
	}
	if v := classify(clientHello(t, "tracker.other.com"), allowed); v != verdictReject {
		t.Fatalf("other SNI: %v", v)
	}
	if v := classify(hello[:len(hello)/2], allowed); v != verdictMore {
		t.Fatalf("partial hello: %v", v)
	}
	for request, want := range map[string]verdict{
		"GET / HTTP/1.1\r\nHost: exempt-test.com\r\n\r\n":                 verdictPass,
		"GET / HTTP/1.1\r\nHost: exempt-test.com:8080\r\n\r\n":            verdictPass,
		"GET / HTTP/1.1\r\nHost: other.com\r\n\r\n":                       verdictReject,
		"GET http://other.com/ HTTP/1.1\r\nHost: exempt-test.com\r\n\r\n": verdictReject,
		"GET / HTTP/1.0\r\n\r\n":                                          verdictReject,
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":                                verdictReject,
		"GET / HTTP/1.1\r\nHost: exempt-test.com\r\n":                     verdictMore,
		"GE":                      verdictMore,
		"SSH-2.0-OpenSSH_9.6\r\n": verdictPass,
		"\x00\x00\x00\x01binary":  verdictPass,
	} {
		if v := classify([]byte(request), allowed); v != want {
			t.Errorf("classify(%q) = %v, want %v", request, v, want)
		}
	}
}

func TestOpenTCPRelaysOnlyMatchingHosts(t *testing.T) {
	previous := neverDirect
	neverDirect = func(netip.Addr) bool { return false }
	defer func() { neverDirect = previous }()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				received <- string(data)
			}()
		}
	}()
	d, _ := newTestDirector(t, publicAnswer)
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	addr, _ := d.pool.Assign("exempt-test.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Minute)

	conn, err := d.openTCP(context.Background(), netip.AddrPortFrom(addr, port).String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: exempt-test.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := <-received; got != "GET / HTTP/1.1\r\nHost: exempt-test.com\r\n\r\n" {
		t.Fatalf("server got %q", got)
	}

	conn, err = d.openTCP(context.Background(), netip.AddrPortFrom(addr, port).String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: other.com\r\n\r\n")); err == nil {
		t.Fatal("a request for another host was relayed")
	}
	if got := <-received; got != "" {
		t.Fatalf("server got %q from a rejected flow", got)
	}
	if d.Stats().GuardResets != 1 {
		t.Fatalf("guard resets %d", d.Stats().GuardResets)
	}
	if _, err := d.openTCP(context.Background(), netip.AddrPortFrom(addr, 53).String()); err == nil {
		t.Fatal("DNS port relayed directly")
	}
	unmapped := netip.MustParseAddr("198.19.200.200")
	if _, err := d.openTCP(context.Background(), netip.AddrPortFrom(unmapped, port).String()); err == nil {
		t.Fatal("unmapped pool address relayed")
	}
}

func TestNeverDirect(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.216.34":         false,
		"10.1.2.3":              true,
		"192.168.1.1":           true,
		"100.64.0.1":            true,
		"127.0.0.1":             true,
		"169.254.169.254":       true,
		"198.19.0.5":            true,
		"198.18.3.4":            true,
		"240.0.0.1":             true,
		"192.0.2.1":             true,
		"2606:4700::1111":       false,
		"fd00::1":               true,
		"fe80::1":               true,
		"64:ff9b::a00:1":        true,
		"2001:db8::1":           true,
		"2001:67c:2e8::a00:105": false,
		"2606:4700:4700::1111":  false,
	} {
		if got := NeverDirect(netip.MustParseAddr(addr)); got != want {
			t.Errorf("NeverDirect(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestPoolPTR(t *testing.T) {
	addr, ok := poolPTR("5.4.19.198.in-addr.arpa")
	if !ok || addr != netip.MustParseAddr("198.19.4.5") {
		t.Fatalf("poolPTR = %v, %v", addr, ok)
	}
	if _, ok := poolPTR("5.4.3.10.in-addr.arpa"); ok {
		t.Fatal("non-pool PTR accepted")
	}
}

// SetServers (Cuven Rome's entrances and TLS name, from the engine): no rule may cover the relay's name, the rules in
// effect are checked again, and no direct flow goes to an entrance address even when an exempt name resolves to it.
func TestSetServersGuardsTheRelay(t *testing.T) {
	d, _ := newTestDirector(t, publicAnswer)
	entrance := netip.MustParseAddr("93.184.216.34")
	other := netip.MustParseAddr("93.184.216.35")
	pool, _ := d.pool.Assign("exempt-test.com", []netip.Addr{entrance, other}, time.Minute)
	if _, addrs, err := d.candidates(pool); err != nil || len(addrs) != 2 {
		t.Fatalf("before SetServers: %v, %v", addrs, err)
	}
	d.SetServers(nil, []netip.Addr{netip.AddrFrom16(entrance.As16())}) // a v4-mapped form matches too
	if _, addrs, err := d.candidates(pool); err != nil || len(addrs) != 1 || addrs[0] != other {
		t.Fatalf("an entrance address is a direct candidate: %v, %v", addrs, err)
	}
	if !d.match("www.exempt-test.com") {
		t.Fatal("the rule went away with addresses only")
	}
	d.SetServers([]string{"relay.exempt-test.com"}, nil)
	if d.match("www.exempt-test.com") {
		t.Fatal("a rule covering the relay's name stayed in effect")
	}
	if n := d.SetRules([]names.Rule{{Domain: "exempt-test.com"}, {Domain: "ok-site.com"}}, 8); n != 1 {
		t.Fatalf("SetRules kept %d rules, want 1 (the relay's name is covered by the other)", n)
	}
	d.SetServers(nil, nil) // the next engine has other servers: the given rules apply again
	if !d.match("www.exempt-test.com") || d.Revision() != 8 {
		t.Fatal("the rules did not come back once the relay's name was gone")
	}
}

// The director outlives engines: a direct flow open to an address that SetServers then makes an entrance is reset,
// TCP and UDP, and the next flow to it does not go direct (dns, lead).
func TestSetServersResetsDirectFlowsToEntrances(t *testing.T) {
	previous := neverDirect
	neverDirect = func(netip.Addr) bool { return false }
	defer func() { neverDirect = previous }()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	d, _ := newTestDirector(t, publicAnswer)
	entrance := netip.MustParseAddr("127.0.0.1")
	pool, _ := d.pool.Assign("exempt-test.com", []netip.Addr{entrance}, time.Minute)
	tcpTarget := netip.AddrPortFrom(pool, uint16(listener.Addr().(*net.TCPAddr).Port)).String()
	udpTarget := netip.AddrPortFrom(pool, uint16(echo.LocalAddr().(*net.UDPAddr).Port)).String()

	conn, err := d.openTCP(context.Background(), tcpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: exempt-test.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	u, _ := d.openUDP()
	defer u.Close()
	if err := u.Send([]byte("ping"), udpTarget); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := u.Receive(ctx); err != nil {
		t.Fatalf("UDP echo before SetServers: %v", err)
	}

	d.SetServers(nil, []netip.Addr{entrance})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := conn.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("the direct TCP flow to the new entrance stayed open")
			}
			break
		}
	}
	if _, _, err := u.Receive(ctx); !errors.Is(err, errClosed) {
		t.Fatalf("the direct UDP flow to the new entrance was not closed: %v", err)
	}
	if c, err := d.openTCP(context.Background(), tcpTarget); err == nil {
		c.Close()
		t.Fatal("a new TCP flow went direct to the entrance")
	}
	u2, _ := d.openUDP()
	defer u2.Close()
	if err := u2.Send([]byte("ping"), udpTarget); err == nil {
		t.Fatal("a new UDP flow went direct to the entrance")
	}
}
