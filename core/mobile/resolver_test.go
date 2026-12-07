package mobile

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/doh/dohtest"
	"github.com/yujielab/cuven-vpn/core/shield"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	resR4      = netip.MustParseAddr("198.19.255.53")
	resR6      = netip.MustParseAddr("fd00:7::53")
	dohServer  = netip.MustParseAddr("192.0.2.1")
	plainDNS   = netip.MustParseAddr("192.0.2.53")
	deviceAddr = tunneltest.Local4
)

// peerTunnel is the engine's tunnel in these tests: what the engine writes goes to a gVisor peer standing for the
// relay and the internet (the DoH and plain DNS servers live there), and the peer's packets come back as the
// tunnel's inbound packets. Every written packet is recorded, for the egress checks.
type peerTunnel struct {
	peer    *tunneltest.Peer
	mu      sync.Mutex
	written [][]byte
	fail    atomic.Bool
	closed  chan struct{}
	once    sync.Once
}

func (p *peerTunnel) WritePacket(packet []byte) error {
	p.mu.Lock()
	p.written = append(p.written, append([]byte(nil), packet...))
	p.mu.Unlock()
	if p.fail.Load() {
		return errors.New("tunnel queue full")
	}
	p.peer.Inject(packet)
	return nil
}

func (p *peerTunnel) ReadPacket(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-p.closed:
			cancel()
		case <-ctx.Done():
		}
	}()
	if packet := p.peer.ReadPacket(ctx); packet != nil {
		return packet, nil
	}
	return nil, io.EOF
}

func (*peerTunnel) TryReadPacket() []byte { return nil }
func (p *peerTunnel) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *peerTunnel) packets() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.written...)
}

// answerA answers an A query with 93.184.216.34, anything else with no data.
func answerA(query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if q.Type == dnsmessage.TypeA {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
	}
	msg, _ := b.Finish()
	return msg
}

func dnsQuery(t testing.TB, id uint16, name string) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	msg, _ := b.Finish()
	return msg
}

// resolverRig is one tunnel session with the resolver serving: an engine on a peer tunnel, the resolver attached,
// the engine's ReadBatch pumped (its device-bound packets counted) and the resolver's answers collected.
type resolverRig struct {
	t       *testing.T
	engine  *Engine
	tun     *peerTunnel
	res     *Resolver
	doh     *dohtest.Server
	plain   *atomic.Int64
	answers chan []byte
	device  atomic.Int64 // packets the engine delivered to the device
}

func modePolicy(mode string) packetPolicy {
	switch mode {
	case "high":
		return packetPolicy{blockLAN: true, blockPlainDNS: true, filterInbound: true}
	case "smart":
		return packetPolicy{blockLAN: true}
	}
	return packetPolicy{}
}

func newResolverRig(t *testing.T, mode string, attach bool) *resolverRig {
	t.Helper()
	pool, _ := dohtest.Cert(t)
	saved := resolverRootCAs
	resolverRootCAs = pool
	t.Cleanup(func() { resolverRootCAs = saved })

	peer := tunneltest.NewPeer(t, dohServer, plainDNS)
	rig := &resolverRig{t: t, tun: &peerTunnel{peer: peer, closed: make(chan struct{})}, answers: make(chan []byte, 64)}
	rig.doh = dohtest.Serve(t, peer, dohServer, answerA)
	rig.plain = dohtest.ServePlain(t, peer, plainDNS, answerA)

	config := fmt.Sprintf(`{"stage":"serve","mode":%q,"doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],`+
		`"plain":"192.0.2.53","r4":"198.19.255.53","r6":"fd00:7::53","local4":"10.7.0.2","local6":"fd00:7::2","mtu":1280}`, mode)
	res, err := NewResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	rig.res = res
	t.Cleanup(res.Close)
	rig.engine = NewEngine()
	if err := rig.engine.SetResolverAddresses(resR4.String(), resR6.String()); err != nil {
		t.Fatal(err)
	}
	open := func(context.Context) (packetTunnel, io.Closer, error) { return rig.tun, nil, nil }
	if err := rig.engine.start(1280, modePolicy(mode), open); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rig.engine.Stop)
	if attach {
		res.Attach(rig.engine)
	}
	go func() {
		for {
			batch, err := rig.engine.ReadBatch()
			if err != nil {
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				batch = batch[2+n:]
				rig.device.Add(1)
			}
		}
	}()
	go func() {
		for {
			batch, err := res.ReadBatch()
			if err != nil {
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				rig.answers <- append([]byte(nil), batch[2:2+n]...)
				batch = batch[2+n:]
			}
		}
	}()
	return rig
}

// ask sends a query from the device to dst:53 through WriteBatch and returns the DNS answer, or nil after wait.
func (rig *resolverRig) ask(dst netip.Addr, id uint16, wait time.Duration) []byte {
	src := netip.AddrPortFrom(deviceAddr, 50000+id)
	if dst.Is6() {
		src = netip.AddrPortFrom(tunneltest.Local6, 50000+id)
	}
	packet := appendTestUDP(src, netip.AddrPortFrom(dst, 53), dnsQuery(rig.t, id, "www.example.com."))
	_ = rig.engine.WriteBatch(encodeTestBatch(packet))
	select {
	case a := <-rig.answers:
		var p dnsmessage.Parser
		h, err := p.Start(a[udpPayloadOffset(a):])
		if err != nil || h.ID != id {
			rig.t.Fatalf("answer %x", a)
		}
		return a[udpPayloadOffset(a):]
	case <-time.After(wait):
		return nil
	}
}

func udpPayloadOffset(packet []byte) int {
	if packet[0]>>4 == 4 {
		return int(packet[0]&0x0f)*4 + 8
	}
	return 48
}

func appendTestUDP(src, dst netip.AddrPort, payload []byte) []byte {
	length := 8 + len(payload)
	var b []byte
	if src.Addr().Is4() {
		b = []byte{0x45, 0, byte((20 + length) >> 8), byte(20 + length), 0, 0, 0x40, 0, 64, 17, 0, 0}
		b = append(b, src.Addr().AsSlice()...)
		b = append(b, dst.Addr().AsSlice()...)
	} else {
		b = []byte{0x60, 0, 0, 0, byte(length >> 8), byte(length), 17, 64}
		b = append(b, src.Addr().AsSlice()...)
		b = append(b, dst.Addr().AsSlice()...)
	}
	ipLen := len(b)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint16(b, uint16(length))
	b = append(b, 0, 0)
	b = append(b, payload...)
	if src.Addr().Is4() {
		binary.BigEndian.PutUint16(b[10:], onesComplement(0, b[:20]))
	}
	sum := uint32(17 + length)
	sum = sumWords(sum, src.Addr().AsSlice())
	sum = sumWords(sum, dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[ipLen+6:], onesComplement(sum, b[ipLen:]))
	return b
}

func sumWords(sum uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func onesComplement(sum uint32, b []byte) uint16 {
	sum = sumWords(sum, b)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// egress checks what reached the tunnel: no packet to r4 or r6 (also as ::ffff:r4), and in the strict modes no
// packet of the resolver's own to port 53 or 853. It returns how many packets went to the DoH server's port 443.
func (rig *resolverRig) egress(strict bool) (doh int) {
	rig.t.Helper()
	for _, packet := range rig.tun.packets() {
		var dst netip.Addr
		var proto byte
		var transport []byte
		switch packet[0] >> 4 {
		case 4:
			dst, proto, transport = netip.AddrFrom4([4]byte(packet[16:20])), packet[9], packet[int(packet[0]&0x0f)*4:]
		case 6:
			dst, proto, transport = netip.AddrFrom16([16]byte(packet[24:40])).Unmap(), packet[6], packet[40:]
		}
		if dst == resR4 || dst == resR6 {
			rig.t.Fatalf("a packet to the resolver's address %s entered the tunnel", dst)
		}
		if (proto != 6 && proto != 17) || len(transport) < 4 {
			continue
		}
		srcPort, dstPort := binary.BigEndian.Uint16(transport), binary.BigEndian.Uint16(transport[2:])
		fromStack := srcPort >= 20000 && srcPort < 21000
		if strict && fromStack && (dstPort == 53 || dstPort == 853) {
			rig.t.Fatalf("strict mode: the resolver sent plain DNS (port %d) into the tunnel", dstPort)
		}
		if fromStack && dst == dohServer && dstPort == 443 {
			doh++
		}
	}
	return doh
}

type panicFilter struct{}

func (panicFilter) Verdict([]byte) (bool, uint16)       { panic("injected") }
func (panicFilter) AnswerVerdict([]byte) (bool, uint16) { panic("injected") }

// TestNoResolverEgress is DESIGN13 I7: in every mode, and under every injected fault, no packet to the resolver's
// addresses reaches tunnel.WritePacket, and in the strict modes the resolver sends nothing to port 53 or 853. A
// working resolver answers over DoH inside the tunnel; 标准 alone falls back to its plain server inside the tunnel.
func TestNoResolverEgress(t *testing.T) {
	const wait = 3 * time.Second
	for _, mode := range []string{"standard", "smart", "high"} {
		strict := mode != "standard"
		t.Run(mode, func(t *testing.T) {
			t.Run("working", func(t *testing.T) {
				rig := newResolverRig(t, mode, true)
				for i, dst := range []netip.Addr{resR4, resR6} {
					a := rig.ask(dst, uint16(1+i), wait)
					if a == nil {
						t.Fatalf("no answer to %s", dst)
					}
					var m dnsmessage.Message
					if err := m.Unpack(a); err != nil || len(m.Answers) != 1 {
						t.Fatalf("answer %+v %v", m, err)
					}
				}
				if rig.egress(strict) == 0 {
					t.Fatal("no DoH packet went into the tunnel")
				}
				if rig.plain.Load() != 0 {
					t.Fatal("the plain server was asked although DoH worked")
				}
				if rig.device.Load() != 0 {
					t.Fatalf("%d of the DoH server's packets reached the device", rig.device.Load())
				}
			})
			t.Run("DoH down", func(t *testing.T) {
				rig := newResolverRig(t, mode, true)
				rig.doh.Close()
				a := rig.ask(resR4, 3, wait)
				if strict && a != nil {
					t.Fatal("strict mode answered without DoH")
				}
				if !strict && (a == nil || rig.plain.Load() == 0) {
					t.Fatal("标准 did not fall back to its plain server inside the tunnel")
				}
				rig.egress(strict)
			})
			t.Run("TLS error", func(t *testing.T) {
				rig := newResolverRig(t, mode, false)
				resolverRootCAs = nil // the test CA is not trusted: every handshake fails
				res, err := NewResolver(fmt.Sprintf(`{"stage":"serve","mode":%q,"doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],"plain":"192.0.2.53","r4":"198.19.255.53","local4":"10.7.0.2"}`, mode))
				if err != nil {
					t.Fatal(err)
				}
				defer res.Close()
				rig.res.Close()
				rig.res = res
				res.Attach(rig.engine)
				go func() {
					for {
						batch, err := res.ReadBatch()
						if err != nil {
							return
						}
						rig.answers <- batch[2:]
					}
				}()
				a := rig.ask(resR4, 4, wait)
				if strict != (a == nil) {
					t.Fatalf("answer %x in mode %s with a failing TLS handshake", a, mode)
				}
				rig.egress(strict)
			})
			t.Run("injected panic", func(t *testing.T) {
				rig := newResolverRig(t, mode, true)
				rig.res.res.SetFilter(panicFilter{})
				if a := rig.ask(resR4, 5, 300*time.Millisecond); a != nil {
					t.Fatal("answered through a panic")
				}
				var stats resolverStats
				if err := json.Unmarshal([]byte(rig.res.StatsJSON()), &stats); err != nil || !stats.Fault {
					t.Fatalf("fault not reported: %s", rig.res.StatsJSON())
				}
				rig.res.res.SetFilter(nil)
				if a := rig.ask(resR4, 6, 300*time.Millisecond); a != nil {
					t.Fatal("a faulted resolver answered")
				}
				rig.egress(strict)
			})
			t.Run("missed attach", func(t *testing.T) {
				rig := newResolverRig(t, mode, false)
				if a := rig.ask(resR4, 7, 300*time.Millisecond); a != nil {
					t.Fatal("answered without a resolver on the path")
				}
				rig.egress(strict)
			})
			t.Run("engine detached", func(t *testing.T) {
				rig := newResolverRig(t, mode, true)
				rig.res.Detach()
				rig.ask(resR6, 8, 300*time.Millisecond)
				rig.egress(strict)
			})
			t.Run("stack full", func(t *testing.T) {
				rig := newResolverRig(t, mode, true)
				rig.tun.fail.Store(true) // every write into the tunnel fails
				for i := range 80 {
					_ = rig.engine.WriteBatch(encodeTestBatch(appendTestUDP(netip.AddrPortFrom(deviceAddr, uint16(40000+i)),
						netip.AddrPortFrom(resR4, 53), dnsQuery(t, uint16(i), "www.example.com."))))
				}
				time.Sleep(200 * time.Millisecond)
				rig.egress(strict)
			})
		})
	}
}

// TestResolverExemptionsRS3: with 例外网络, the exemption layer's non-exempt queries (UDP and TCP) are answered by the
// core resolver over DoH inside the tunnel, from the exemption resolver's address; nothing is forwarded in plain.
func TestResolverExemptionsRS3(t *testing.T) {
	rig := newResolverRig(t, "smart", false)
	const exemptResolver = "198.19.255.9"
	res, err := NewResolver(`{"stage":"serve","mode":"smart","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],` +
		`"r4":"198.19.255.53","exempt":"` + exemptResolver + `","local4":"10.7.0.2","mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	rig.res.Close()
	rig.res = res
	go func() {
		for {
			batch, err := res.ReadBatch()
			if err != nil {
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				rig.answers <- append([]byte(nil), batch[2:2+n]...)
				batch = batch[2+n:]
			}
		}
	}()
	bypass, err := NewBypass(`{"resolver":"` + exemptResolver + `","upstream":["192.0.2.53"],"ipv4":true,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	bypass.Attach(rig.engine)
	res.Attach(rig.engine)
	res.AttachExemptions(bypass)

	query := appendTestUDP(netip.AddrPortFrom(deviceAddr, 51111), netip.AddrPortFrom(netip.MustParseAddr(exemptResolver), 53), dnsQuery(t, 77, "www.example.com."))
	if err := bypass.WriteBatch(encodeTestBatch(query)); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-rig.answers:
		if got := netip.AddrFrom4([4]byte(a[12:16])); got.String() != exemptResolver {
			t.Fatalf("answer from %s", got)
		}
		var m dnsmessage.Message
		if err := m.Unpack(a[udpPayloadOffset(a):]); err != nil || m.Header.ID != 77 || len(m.Answers) != 1 {
			t.Fatalf("answer %+v %v", m, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer through the exemption layer")
	}
	if rig.plain.Load() != 0 {
		t.Fatal("a query went to the plain server")
	}
	if rig.egress(true) == 0 {
		t.Fatal("no DoH packet")
	}
	// Taken off the layer (or closed) in a strict mode, the non-exempt queries are dropped, never sent in clear.
	res.AttachExemptions(nil)
	if err := bypass.WriteBatch(encodeTestBatch(query)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if rig.plain.Load() != 0 {
		t.Fatal("a strict mode fell back to the plain forward")
	}
	res.AttachExemptions(bypass)
	res.Close()
	if err := bypass.WriteBatch(encodeTestBatch(query)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if rig.plain.Load() != 0 {
		t.Fatal("closing the resolver in a strict mode restored the plain forward")
	}
	rig.egress(true)
}

// TestResolverExemptionsStandardRelease: in 标准, taking the resolver off the exemption layer restores today's plain
// forward inside the tunnel.
func TestResolverExemptionsStandardRelease(t *testing.T) {
	rig := newResolverRig(t, "standard", false)
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["192.0.2.53"],"ipv4":true,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	bypass.Attach(rig.engine)
	rig.res.AttachExemptions(bypass)
	rig.res.AttachExemptions(nil)
	query := appendTestUDP(netip.AddrPortFrom(deviceAddr, 51112), netip.AddrPortFrom(netip.MustParseAddr("198.19.255.9"), 53), dnsQuery(t, 78, "www.example.com."))
	if err := bypass.WriteBatch(encodeTestBatch(query)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for rig.plain.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rig.plain.Load() == 0 {
		t.Fatal("标准 did not restore the plain forward")
	}
}

// TestResolverShadowStage: RS1 in 标准 changes nothing on the path: the system's plain query still goes to its server
// inside the tunnel and its answer to the device; the same question asked over DoH is compared.
func TestResolverShadowStage(t *testing.T) {
	pool, _ := dohtest.Cert(t)
	saved := resolverRootCAs
	resolverRootCAs = pool
	defer func() { resolverRootCAs = saved }()
	peer := tunneltest.NewPeer(t, dohServer, plainDNS)
	tun := &peerTunnel{peer: peer, closed: make(chan struct{})}
	dohtest.Serve(t, peer, dohServer, answerA)
	plain := dohtest.ServePlain(t, peer, plainDNS, answerA)
	res, err := NewResolver(`{"stage":"shadow","mode":"standard","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],"plain":"192.0.2.53","local4":"10.7.0.2"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	engine := NewEngine()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop()
	res.Attach(engine)
	delivered := make(chan []byte, 16)
	go func() {
		for {
			batch, err := engine.ReadBatch()
			if err != nil {
				return
			}
			delivered <- batch
		}
	}()
	q := appendTestUDP(netip.AddrPortFrom(deviceAddr, 52222), netip.AddrPortFrom(plainDNS, 53), dnsQuery(t, 9, "www.example.com."))
	if err := engine.WriteBatch(encodeTestBatch(q)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-delivered:
	case <-time.After(3 * time.Second):
		t.Fatalf("the system's own answer did not reach the device (plain %d, written %d)", plain.Load(), len(tun.packets()))
	}
	if plain.Load() != 1 {
		t.Fatal("the plain query did not reach its server")
	}
	deadline := time.Now().Add(3 * time.Second)
	var stats resolverStats
	for time.Now().Before(deadline) {
		_ = json.Unmarshal([]byte(res.StatsJSON()), &stats)
		if stats.Shadow != nil && stats.Shadow.Compared == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if stats.Shadow == nil || stats.Shadow.Compared != 1 || stats.Shadow.Agreed != 1 || stats.DNSPath != "" {
		t.Fatalf("shadow stats %s", res.StatsJSON())
	}
	// The shadow stage refuses the strict modes: it would ask nothing but there is nothing to compare.
	if _, err := NewResolver(`{"stage":"shadow","mode":"high","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],"local4":"10.7.0.2"}`); err == nil {
		t.Fatal("shadow accepted in 高安全模式")
	}
}

func TestNewResolverRefuses(t *testing.T) {
	for name, config := range map[string]string{
		"not JSON":            `x`,
		"no stage":            `{"mode":"standard","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"local4":"10.7.0.2"}`,
		"bad mode":            `{"stage":"serve","mode":"x","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2"}`,
		"no local address":    `{"stage":"serve","mode":"smart","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53"}`,
		"strict without DoH":  `{"stage":"serve","mode":"high","plain":"192.0.2.53","r4":"198.19.255.53","local4":"10.7.0.2"}`,
		"r4 not IPv4":         `{"stage":"serve","mode":"smart","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"fd00::1","local4":"10.7.0.2"}`,
		"exempt outside pool": `{"stage":"serve","mode":"smart","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","exempt":"10.0.0.1","local4":"10.7.0.2"}`,
		"no served address":   `{"stage":"serve","mode":"smart","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"local4":"10.7.0.2"}`,
		"rebind block smart":  `{"stage":"serve","mode":"smart","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","rebindBlock":true}`,
		"rebind block high":   `{"stage":"serve","mode":"high","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","rebindBlock":true}`,
		"accept in high":      `{"stage":"serve","mode":"high","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","accept":true}`,
		"spread in high":      `{"stage":"serve","mode":"high","doh":"https://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","spread":[{"doh":"https://e.test/q","bootstrap":["192.0.2.2"]}]}`,
		"http URL":            `{"stage":"serve","mode":"smart","doh":"http://d.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2"}`,
	} {
		if r, err := NewResolver(config); err == nil {
			r.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	// 标准 with a custom plain server and no DoH serves core-plain.
	r, err := NewResolver(`{"stage":"serve","mode":"standard","plain":"192.0.2.53","r4":"198.19.255.53","local4":"10.7.0.2"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !json.Valid([]byte(r.StatsJSON())) || !containsPath(r.StatsJSON(), "core-plain") {
		t.Fatalf("stats %s", r.StatsJSON())
	}
}

func containsPath(stats, path string) bool {
	var s resolverStats
	return json.Unmarshal([]byte(stats), &s) == nil && s.DNSPath == path
}

// TestResolverProbe: the C6 probe through the whole path: the device asks the probe name at r4 and gets the MAC only
// this tunnel's key gives, answered on the device without any packet to the provider.
func TestResolverProbe(t *testing.T) {
	rig := newResolverRig(t, "high", false)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	res, err := NewResolver(`{"stage":"serve","mode":"high","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],` +
		`"r4":"198.19.255.53","local4":"10.7.0.2","probeKey":"` + base64.StdEncoding.EncodeToString(key) + `","probeZone":"probe.example"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	rig.res.Close()
	res.Attach(rig.engine)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 44, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("deadbeef000102034ff9755318444614.df963615b7.probe.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	_ = rig.engine.WriteBatch(encodeTestBatch(appendTestUDP(netip.AddrPortFrom(deviceAddr, 53000), netip.AddrPortFrom(resR4, 53), q)))
	batch, err := res.ReadBatch()
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(batch[2+28:]); err != nil || len(m.Answers) != 1 {
		t.Fatalf("probe answer %+v %v", m, err)
	}
	if txt := m.Answers[0].Body.(*dnsmessage.TXTResource).TXT; len(txt) != 1 || txt[0] != "e8345be5a4dbc278" {
		t.Fatalf("probe TXT %v", txt)
	}
	if rig.doh.Requests.Load() != 0 {
		t.Fatal("the probe reached the provider")
	}
	rig.egress(true)
}

// answerDDR answers _dns.resolver.arpa SVCB with one DoH designation (dns.test, hint 192.0.2.1) and anything else
// like answerA.
func answerDDR(query []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	if q.Type != dnsmessage.TypeSVCB || q.Name.String() != "_dns.resolver.arpa." {
		return answerA(query)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.SVCBResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.SVCBResource{
		Priority: 1, Target: dnsmessage.MustNewName("dns.test."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: []byte{2, 'h', '2'}},
			{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1}},
			{Key: dnsmessage.SVCParamDOHPath, Value: []byte("/dns-query{?dns}")}}})
	msg, _ := b.Finish()
	return msg
}

// TestResolverDiscovery: 标准 with a custom plain server asks it for a designated resolver (RFC 9462) inside the
// tunnel and upgrades to DoH only when the designated resolver's certificate covers the plain server's address.
func TestResolverDiscovery(t *testing.T) {
	pool, _ := dohtest.Cert(t)
	saved := resolverRootCAs
	resolverRootCAs = pool
	defer func() { resolverRootCAs = saved }()
	for _, c := range []struct {
		plain    netip.Addr
		upgraded bool
	}{
		{dohServer, true}, // the certificate covers 192.0.2.1
		{plainDNS, false}, // it does not cover 192.0.2.53
	} {
		peer := tunneltest.NewPeer(t, dohServer, plainDNS)
		tun := &peerTunnel{peer: peer, closed: make(chan struct{})}
		dohtest.Serve(t, peer, dohServer, answerA)
		dohtest.ServePlain(t, peer, c.plain, answerDDR)
		res, err := NewResolver(fmt.Sprintf(`{"stage":"serve","mode":"standard","plain":%q,"discover":true,"r4":"198.19.255.53","local4":"10.7.0.2"}`, c.plain))
		if err != nil {
			t.Fatal(err)
		}
		engine := NewEngine()
		open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
		if err := engine.start(1280, packetPolicy{}, open); err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				if _, err := engine.ReadBatch(); err != nil {
					return
				}
			}
		}()
		res.Attach(engine)
		var stats resolverStats
		waitDiscovery(t, res)
		_ = json.Unmarshal([]byte(res.StatsJSON()), &stats)
		if got := stats.DNSPath == "core-doh"; got != c.upgraded {
			t.Errorf("plain %s: path %s", c.plain, stats.DNSPath)
		}
		if d := res.discovered.Load(); c.upgraded && (d == nil || d.SharedBudget() != res.budget) {
			t.Errorf("plain %s: the discovered client does not share the resolver's budget", c.plain)
		}
		res.Close()
		engine.Stop()
	}
	if _, err := NewResolver(`{"stage":"serve","mode":"smart","plain":"192.0.2.53","discover":true,"r4":"198.19.255.53","local4":"10.7.0.2"}`); err == nil {
		t.Error("discovery accepted in a strict mode")
	}
}

// adoptingShield is the shield's gate for this test: it adopts every first request segment to port 80.
type adoptingShield struct{ r *Resolver }

func (adoptingShield) Intercept([]byte) bool { return false }
func (s adoptingShield) Outbound(p []byte) shield.Verdict {
	if len(p) > 40 && p[9] == 6 && binary.BigEndian.Uint16(p[22:]) == 80 && s.r.adopt(p) {
		return shield.Drop
	}
	return shield.Forward
}
func (adoptingShield) Divert([]byte) bool            { return false }
func (adoptingShield) Inbound([]byte) shield.Verdict { return shield.Forward }

// TestResolverAcceptPath: through the engine's slots, an adopted upload's later segments never enter the tunnel
// (only the reset for the server does), and the server's packets for it never reach the device.
func TestResolverAcceptPath(t *testing.T) {
	rig := newResolverRig(t, "smart", false)
	res, err := NewResolver(`{"stage":"serve","mode":"smart","doh":"https://dns.test/dns-query","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","accept":true,"noPrewarm":true}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	rig.res.Close()
	res.Attach(rig.engine)
	composerOf(rig.engine).setInner(adoptingShield{res})
	answers := make(chan []byte, 64)
	go func() {
		for {
			batch, err := res.ReadBatch()
			if err != nil {
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				answers <- append([]byte(nil), batch[2:2+n]...)
				batch = batch[2+n:]
			}
		}
	}()
	collector := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 80)
	dev := netip.AddrPortFrom(deviceAddr, 41000)
	seg := func(seq, ack uint32, flags byte, data string) []byte {
		return tcpSegment(dev, collector, seq, ack, flags, data)
	}
	head := "POST /e HTTP/1.1\r\nHost: c.example\r\nContent-Length: 6\r\n\r\nabc"
	before := len(rig.tun.packets())
	_ = rig.engine.WriteBatch(encodeTestBatch(seg(1000, 5000, 0x18, head)))
	_ = rig.engine.WriteBatch(encodeTestBatch(seg(1000+uint32(len(head)), 5000, 0x18, "def")))
	written := rig.tun.packets()[before:]
	if len(written) != 1 || written[0][33]&0x04 == 0 {
		t.Fatalf("into the tunnel: %d packets (want only the server's reset)", len(written))
	}
	// The device gets ACKs and the 204 from the collector's address.
	got := ""
	deadline := time.After(2 * time.Second)
	for !strings.Contains(got, "204 No Content") {
		select {
		case a := <-answers:
			if netip.AddrFrom4([4]byte(a[12:16])) == collector.Addr() && len(a) > 40 {
				got += string(a[40:])
			}
		case <-deadline:
			t.Fatalf("no 204 (got %q)", got)
		}
	}
	// The server's late packets for the adopted flow are dropped before the device.
	if composerOf(rig.engine).Inbound(tcpSegment(collector, dev, 5000, 1000, 0x10, "")) != shield.Drop {
		t.Error("the server's packet of an adopted flow reached the device")
	}
	if composerOf(rig.engine).Inbound(tcpSegment(collector, netip.AddrPortFrom(deviceAddr, 41001), 5000, 1000, 0x10, "")) != shield.Forward {
		t.Error("another flow's packet was dropped")
	}
}

// tcpSegment builds an IPv4 TCP segment with valid checksums.
func tcpSegment(src, dst netip.AddrPort, seq, ack uint32, flags byte, data string) []byte {
	length := 20 + len(data)
	b := []byte{0x45, 0, byte((20 + length) >> 8), byte(20 + length), 0, 0, 0x40, 0, 64, 6, 0, 0}
	b = append(b, src.Addr().AsSlice()...)
	b = append(b, dst.Addr().AsSlice()...)
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint32(b, seq)
	b = binary.BigEndian.AppendUint32(b, ack)
	b = append(b, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[10:], onesComplement(0, b[:20]))
	sum := sumWords(sumWords(uint32(6+length), src.Addr().AsSlice()), dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[start+16:], onesComplement(sum, b[start:]))
	return b
}

// plainFromStack counts the client stack's packets to port 53 in what reached the tunnel.
func plainFromStack(packets [][]byte) int {
	n := 0
	for _, p := range packets {
		if len(p) < 24 || p[0]>>4 != 4 || (p[9] != 6 && p[9] != 17) {
			continue
		}
		ihl := int(p[0]&0x0f) * 4
		src, dst := binary.BigEndian.Uint16(p[ihl:]), binary.BigEndian.Uint16(p[ihl+2:])
		if src >= 20000 && src < 21000 && dst == 53 {
			n++
		}
	}
	return n
}

// TestCloseSendsNoPlain (the lead's review of fad05f9): closing a 标准 resolver while DoH queries are in flight must
// not turn their failures into plain queries. Several rounds, each closing at a different point.
func TestCloseSendsNoPlain(t *testing.T) {
	for round := range 8 {
		rig := newResolverRig(t, "standard", true)
		rig.doh.SetAnswer(func(q []byte) []byte {
			time.Sleep(150 * time.Millisecond)
			return answerA(q)
		})
		// Warm the connection, so the queries below are in flight on it.
		if rig.ask(resR4, 1, 3*time.Second) == nil {
			t.Fatal("no answer while warm")
		}
		for i := range 12 {
			_ = rig.engine.WriteBatch(encodeTestBatch(appendTestUDP(netip.AddrPortFrom(deviceAddr, uint16(43000+i)),
				netip.AddrPortFrom(resR4, 53), dnsQuery(t, uint16(100+i), "www.example.com."))))
		}
		time.Sleep(time.Duration(round*20) * time.Millisecond)
		rig.res.Close()
		time.Sleep(300 * time.Millisecond)
		if n := plainFromStack(rig.tun.packets()); n != 0 || rig.plain.Load() != 0 {
			t.Fatalf("round %d: %d plain packets (%d at the server) after Close", round, n, rig.plain.Load())
		}
	}
}

// TestDiscoveryKeepsFallback (the lead's review): after RFC 9462 discovery upgrades 标准 to DoH, a failing DoH query
// still falls back to the plain server inside the tunnel and gets an answer.
func TestDiscoveryKeepsFallback(t *testing.T) {
	pool, _ := dohtest.Cert(t)
	saved := resolverRootCAs
	resolverRootCAs = pool
	defer func() { resolverRootCAs = saved }()
	peer := tunneltest.NewPeer(t, dohServer)
	tun := &peerTunnel{peer: peer, closed: make(chan struct{})}
	srv := dohtest.Serve(t, peer, dohServer, answerA)
	plain := dohtest.ServePlain(t, peer, dohServer, answerDDR)
	res, err := NewResolver(`{"stage":"serve","mode":"standard","plain":"192.0.2.1","discover":true,"r4":"198.19.255.53","local4":"10.7.0.2"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	engine := NewEngine()
	if err := engine.start(1280, packetPolicy{}, func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop()
	go func() {
		for {
			if _, err := engine.ReadBatch(); err != nil {
				return
			}
		}
	}()
	res.Attach(engine)
	waitDiscovery(t, res)
	if !containsPath(res.StatsJSON(), "core-doh") {
		t.Fatal("no upgrade")
	}
	srv.SetAnswer(func([]byte) []byte { return nil }) // DoH now fails (HTTP 502)
	before := plain.Load()
	_ = engine.WriteBatch(encodeTestBatch(appendTestUDP(netip.AddrPortFrom(deviceAddr, 44000), netip.AddrPortFrom(resR4, 53), dnsQuery(t, 7, "www.example.com."))))
	batch, err := res.ReadBatch()
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(batch[2+28:]); err != nil || m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
		t.Fatalf("answer %+v %v", m.Header, err)
	}
	if plain.Load() != before+1 {
		t.Fatalf("the plain server was asked %d times", plain.Load()-before)
	}
}

// TestSteerAdapter: the shield.Steerer shape maps onto Steering; nothing is refused before the probe passed.
func TestSteerAdapter(t *testing.T) {
	res, err := NewResolver(`{"stage":"serve","mode":"standard","doh":"https://dns.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","steer":true}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	a := res.steerer()
	if a == nil || a.RefusePort(853) || a.RefuseListed([]byte("dns.google")) {
		t.Fatal("refused before the probe passed")
	}
	res.steering.ProbePassed(time.Now())
	a.FlowStarted()
	if !a.RefusePort(853) {
		t.Fatal("armed adapter does not refuse port 853")
	}
	// The lead's review (shield blocker on 429abdc): with no DoH/HTTPDNS list yet, RefuseListed refuses nothing,
	// whatever name it is given.
	for _, name := range []string{"www.example.org", "accounts.google.com", "dns.google", "dns.test"} {
		if a.RefuseListed([]byte(name)) {
			t.Fatalf("armed adapter refused %s without a list", name)
		}
	}
	if st := res.steering.Stats(); st.RefusedName != 0 {
		t.Fatalf("%d names counted as refused", st.RefusedName)
	}
	// With a list it refuses listed names only, and never the session's own DoH host.
	listed := steerAdapter{s: res.steering, listed: func(n []byte) bool { return string(n) == "dns.google" || string(n) == "dns.test" }}
	if !listed.RefuseListed([]byte("dns.google")) || listed.RefuseListed([]byte("dns.test")) || listed.RefuseListed([]byte("www.example.org")) {
		t.Fatal("listed adapter: wrong refusals (the session's own DoH host must pass)")
	}
	off, _ := NewResolver(`{"stage":"serve","mode":"standard","doh":"https://dns.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2"}`)
	defer off.Close()
	// Stored as the shield will store it: an interface holding the off result must be nil itself.
	var held interface {
		FlowStarted()
		RefusePort(uint16) bool
		RefuseListed([]byte) bool
	} = off.steerer()
	if held != nil {
		t.Fatal("steering off gives a non-nil Steerer (typed nil)")
	}
}

// TestAppendBatchPacket: a packet the batch format cannot frame is dropped, never truncated, and zeroed either way.
func TestAppendBatchPacket(t *testing.T) {
	small, big := []byte{1, 2, 3}, make([]byte, 70000)
	big[0] = 9
	batch := appendBatchPacket(nil, small)
	batch = appendBatchPacket(batch, big)
	if len(batch) != 5 || batch[1] != 3 || big[0] != 0 || small[0] != 0 {
		t.Fatalf("batch %x", batch)
	}
}

// TestRetiredResolverDiverts (the lead's review): after Detach, the client stack's late segments on the old engine are
// still diverted for tunnel.ClientLinger (never the device's), while the resolver no longer answers there.
func TestRetiredResolverDiverts(t *testing.T) {
	rig := newResolverRig(t, "smart", true)
	if rig.ask(resR4, 1, 3*time.Second) == nil {
		t.Fatal("no answer")
	}
	var port uint16
	for _, p := range rig.tun.packets() {
		if src := binary.BigEndian.Uint16(p[20:]); p[9] == 6 && src >= 20000 && src < 21000 {
			port = src
			break
		}
	}
	if port == 0 {
		t.Fatal("no DoH connection seen")
	}
	late := tcpSegment(netip.AddrPortFrom(dohServer, 443), netip.AddrPortFrom(deviceAddr, port), 1, 1, 0x10, "")
	rig.res.Detach()
	c := composerOf(rig.engine)
	if !c.Divert(late) {
		t.Fatal("a late segment of the stack's connection is not diverted after Detach")
	}
	if c.Intercept(appendTestUDP(netip.AddrPortFrom(deviceAddr, 5), netip.AddrPortFrom(resR4, 53), dnsQuery(t, 2, "x.example."))) {
		t.Fatal("a detached resolver still intercepts")
	}
	time.Sleep(tunnel.ClientLinger + 500*time.Millisecond)
	if c.Divert(late) {
		t.Fatal("still diverting after the linger")
	}
}

// TestDoHClientsShareBudget (the lead's review): every DoH client of a resolver draws on the resolver's one budget;
// the spread presets through one child of half of it, so the profile's provider keeps the other half. The discovered
// client is checked in TestResolverDiscovery.
func TestDoHClientsShareBudget(t *testing.T) {
	res, err := NewResolver(`{"stage":"serve","mode":"standard","doh":"https://dns.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2",` +
		`"spread":[{"doh":"https://e.test/q","bootstrap":["192.0.2.2"]},{"doh":"https://f.test/q","bootstrap":["192.0.2.3"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	if res.budget == nil || res.doh.SharedBudget() != res.budget {
		t.Fatal("the profile's DoH client has its own budget")
	}
	presets := res.spread[0].SharedBudget()
	if presets == nil || presets == res.budget || presets.Parent() != res.budget || presets.Limit() != dohBudget/2 {
		t.Fatal("the spread presets do not share a child of half the resolver's budget")
	}
	for i, c := range res.spread {
		if c.SharedBudget() != presets {
			t.Fatalf("spread client %d has its own budget", i)
		}
	}
}

// waitDiscovery waits for discovery to finish; its own 15 s bound ends it, so the 60 s here only catches a discovery
// that never started.
func waitDiscovery(t *testing.T, res *Resolver) {
	t.Helper()
	select {
	case <-res.discoverDone:
	case <-time.After(60 * time.Second):
		t.Fatal("discovery never finished")
	}
}
