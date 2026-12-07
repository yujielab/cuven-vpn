package mobile

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/shield"
	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// clientHelloRecords returns a crypto/tls client's first flight for serverName.
func clientHelloRecords(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		conn := tls.Client(client, &tls.Config{ServerName: serverName, CurvePreferences: []tls.CurveID{tls.X25519}})
		_ = conn.Handshake()
		_ = conn.Close()
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out []byte
	buf := make([]byte, 16<<10)
	for {
		n, err := server.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) >= 5 && len(out) >= 5+int(binary.BigEndian.Uint16(out[3:5])) {
			return out
		}
	}
}

// tlsSegment is an IPv4 TCP segment from the device carrying payload (checksums are not checked by the engine).
func tlsSegment(srcPort uint16, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	binary.BigEndian.PutUint32(tcp[4:8], 1000)
	binary.BigEndian.PutUint32(tcp[8:12], 9000)
	tcp[12], tcp[13] = 5<<4, 0x18
	copy(tcp[20:], payload)
	return testIPv4("172.16.0.2", "93.184.216.34", protocolTCP, tcp)
}

// usePromotedCatalog makes new shields start with the built-in catalogue promoted to the verified tier, for tests of
// the blocking paths (the built-in blocks only Lab-verified services).
func usePromotedCatalog(t *testing.T) {
	c := *trackerdata.Builtin()
	c.Services = append([]trackerdata.Service(nil), c.Services...)
	for i := range c.Services {
		c.Services[i].Tier = trackerdata.TierVerified
	}
	shield.UseCatalog(&c, 1)
	t.Cleanup(func() { shield.UseCatalog(nil, 0) })
}

func TestNewShieldConfig(t *testing.T) {
	for _, bad := range []string{"", "{", `{"mode":"fast"}`, `{"mode":"standard","sessionHosts":` + strings.Repeat(`"a",`, 70) + `"a"]}`} {
		if _, err := NewShield(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	s, err := NewShield(`{"mode":"strict","dnsInPlace":true,"cname":true}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !strings.Contains(s.StatsJSON(), `"strict":true`) {
		t.Fatal(s.StatsJSON())
	}
}

// The shield on the engine's path: a hello for a listed name reaches the tunnel only as a reset of the same length,
// the device gets a reset through ReadBatch, and the report counts it.
func TestShieldOnEngine(t *testing.T) {
	usePromotedCatalog(t)
	s, err := NewShield(`{"mode":"standard","sessionHosts":["relay.example.net"]}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	engine, sink := NewEngine(), newQueueTunnel()
	defer engine.Stop()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
	if err := engine.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	engine.SetShield(s)
	blocked := tlsSegment(50000, clientHelloRecords(t, "inapps.appsflyer.com"))
	passed := tlsSegment(50001, clientHelloRecords(t, "www.example.org"))
	if err := engine.WriteBatch(encodeTestBatch(blocked, passed)); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	outbound := sink.outbound
	sink.mu.Unlock()
	if len(outbound) != 2 {
		t.Fatalf("%d packets reached the tunnel", len(outbound))
	}
	if outbound[0][33] != 0x14 || strings.Contains(string(outbound[0]), "appsflyer") {
		t.Fatal("the blocked hello reached the tunnel")
	}
	if outbound[1][33] != 0x18 || !strings.Contains(string(outbound[1]), "example.org") {
		t.Fatal("the passed hello was changed")
	}
	done := make(chan []byte, 1)
	go func() {
		batch, err := s.ReadBatch()
		if err != nil {
			t.Error(err)
		}
		done <- batch
	}()
	select {
	case batch := <-done:
		if len(batch) != 2+40 || batch[2+33] != 0x14 {
			t.Fatalf("device batch %x", batch)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadBatch did not return the device's reset")
	}
	if stats := s.StatsJSON(); !strings.Contains(stats, `"tls":{"checked":2,"blocked":1`) {
		t.Fatal(stats)
	}
	if ok, err := s.Control(`{"rev":1,"pause":60}`); !ok || err != nil {
		t.Fatal("control")
	}
	if !strings.Contains(s.StatsJSON(), `"state":"paused"`) {
		t.Fatal("pause not reported")
	}
	if _, err := s.Control("x"); err == nil {
		t.Fatal("bad control accepted")
	}
	engine.SetShield(nil)
	again := tlsSegment(50002, clientHelloRecords(t, "inapps.appsflyer.com"))
	_ = engine.WriteBatch(encodeTestBatch(again))
	sink.mu.Lock()
	last := sink.outbound[len(sink.outbound)-1]
	sink.mu.Unlock()
	if last[33] != 0x18 {
		t.Fatal("a detached shield still judged")
	}
	s.Close()
	if _, err := s.ReadBatch(); err == nil {
		t.Fatal("ReadBatch after Close")
	}
}

// With 例外网络: a listed name is never exempt even when a rule covers it, and a query for it to the layer's resolver
// gets the blocked answer from that resolver (NOERROR, no records).
func TestShieldWithBypass(t *testing.T) {
	usePromotedCatalog(t)
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	if err := bypass.SetRules(`{"v":1,"enabled":true,"revision":1,"rules":[{"domain":"umeng.com","exact":false}]}`); err != nil {
		t.Fatal(err)
	}
	s, err := NewShield(`{"mode":"smart"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	bypass.SetShield(s)
	if bypass.director.Matches("ulogs.umeng.com") || !bypass.director.Matches("www.umeng.com") {
		t.Fatal("a listed name is exempt, or the carve-out took the zone")
	}
	client := netip.MustParseAddrPort("172.16.0.2:53001")
	resolver := netip.MustParseAddrPort("198.19.255.9:53")
	if err := bypass.WriteBatch(encodeTestBatch(bypassTestPacket(client, resolver, dnsQueryMessage("ulogs.umeng.com")))); err != nil {
		t.Fatal(err)
	}
	batch, err := bypass.ReadBatch()
	if err != nil {
		t.Fatal(err)
	}
	answer := batch[2:]
	if netip.AddrFrom4([4]byte(answer[12:16])) != resolver.Addr() {
		t.Fatal("answer not from the layer's resolver")
	}
	dns := answer[28:]
	if dns[3]&0x0f != 0 || binary.BigEndian.Uint16(dns[6:8]) != 0 || binary.BigEndian.Uint16(dns[8:10]) != 1 {
		t.Fatalf("not NODATA with an SOA: %x", dns[:12])
	}
	if stats := s.StatsJSON(); !strings.Contains(stats, `"dns":{"checked":1,"blocked":1`) || strings.Contains(stats, `"byService":[]`) {
		t.Fatalf("a block through 例外网络 is missing from the report: %s", stats)
	}
	if recent := s.RecentJSON(); !strings.Contains(recent, `"gate":"dns"`) {
		t.Fatal(recent)
	}
	bypass.SetShield(nil)
	if !bypass.director.Matches("ulogs.umeng.com") {
		t.Fatal("the carve-out outlived the shield")
	}
}

// 高安全模式 forces the in-place DNS layer and the CNAME check off whatever the configuration asks.
func TestNewShieldStrictOverrides(t *testing.T) {
	usePromotedCatalog(t)
	query := bypassTestPacket(netip.MustParseAddrPort("172.16.0.2:53001"), netip.MustParseAddrPort("8.8.8.8:53"), dnsQueryMessage("ulogs.umeng.com"))
	for mode, want := range map[string]shield.Verdict{"standard": shield.Drop, "smart": shield.Forward, "strict": shield.Forward} {
		s, err := NewShield(`{"mode":"` + mode + `","dnsInPlace":true,"cname":true}`)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.s.Outbound(append([]byte(nil), query...)); got != want {
			t.Errorf("%s: in-place DNS verdict %v", mode, got)
		}
		s.Close()
	}
}

// An answer the shield replaces under 例外网络 reaches the device from the layer's resolver, as the reply it replaces
// would after the exemption rewrite.
func TestShieldAnswerRewrittenForBypass(t *testing.T) {
	usePromotedCatalog(t)
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	s, err := NewShield(`{"mode":"standard","cname":true}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	engine, sink := NewEngine(), newQueueTunnel()
	defer engine.Stop()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
	if err := engine.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	engine.SetShield(s)
	bypass.SetShield(s)
	bypass.Attach(engine)
	client := netip.MustParseAddrPort("172.16.0.2:53001")
	resolver := netip.MustParseAddrPort("198.19.255.9:53")
	if err := bypass.WriteBatch(encodeTestBatch(bypassTestPacket(client, resolver, dnsQueryMessage("metrics.shop-example.com")))); err != nil {
		t.Fatal(err)
	}
	// The upstream's answer: an alias into Adobe's collection zone.
	answer := dnsQueryMessage("metrics.shop-example.com")
	answer[2], answer[3], answer[7] = 0x81, 0x80, 1
	answer = append(answer, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60)
	target := []byte{8}
	target = append(target, "customer"...)
	target = append(target, 2, 's', 'c', 6, 'o', 'm', 't', 'r', 'd', 'c', 3, 'n', 'e', 't', 0)
	answer = binary.BigEndian.AppendUint16(answer, uint16(len(target)))
	answer = append(answer, target...)
	sink.inbound <- bypassTestPacket(netip.MustParseAddrPort("1.1.1.1:53"), client, answer)
	go engine.ReadBatch() // delivers nothing: the shield drops the answer and queues its own
	got := make(chan []byte, 1)
	go func() {
		b, _ := s.ReadBatch()
		got <- b
	}()
	var batch []byte
	select {
	case batch = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no replacement answer")
	}
	if len(batch) < 2+16 {
		t.Fatal("empty batch")
	}
	if src := netip.AddrFrom4([4]byte(batch[2+12 : 2+16])); src != resolver.Addr() {
		t.Fatalf("replacement answer from %v, want the layer's resolver", src)
	}
}

func TestRegistrableStart(t *testing.T) {
	for name, want := range map[string]int{"www.example.co.uk": 4, "example.com": 0, "co.uk": -1, "a.b.example.org": 4} {
		if got := registrableStart([]byte(name)); got != want {
			t.Errorf("%s: %d, want %d", name, got, want)
		}
	}
	if registrableStart(nil) != -1 {
		t.Error("empty name")
	}
}

// registrableStart copies no name: x/net's PublicSuffix boxes one netip parse error that points into the name (it
// copies nothing), so at most one small allocation per check; EffectiveTLDPlusOne's errors, which format the name,
// are never built.
func TestRegistrableStartAllocations(t *testing.T) {
	for _, name := range []string{"www.zvorkel.example", "co.uk", "192.0.2.1", "github.io", "a.b.c.zvorkel.test"} {
		b := []byte(name)
		if a := testing.AllocsPerRun(100, func() { registrableStart(b) }); a > 1 {
			t.Errorf("%s: %v allocations", name, a)
		}
	}
	if registrableStart([]byte("192.0.2.1")) != -1 || registrableStart([]byte("github.io")) != -1 {
		t.Error("IP literal or public suffix given a registrable domain")
	}
}

// TestShieldWithArmedSteering: the dns track's real steering adapter, armed, on the shield through the composer.
// Port 853 is refused; names the shield passes, sign-in hosts among them, reach the tunnel unchanged (C8 refuses by
// name only names on tracker-core's DoH/HTTPDNS lists, which the catalogue does not carry yet).
func TestShieldWithArmedSteering(t *testing.T) {
	usePromotedCatalog(t)
	res, err := NewResolver(`{"stage":"serve","mode":"standard","doh":"https://dns.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","steer":true}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	s, err := NewShield(`{"mode":"standard"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	engine, sink := NewEngine(), newQueueTunnel()
	defer engine.Stop()
	open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
	if err := engine.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	res.Attach(engine)
	engine.SetShield(s)
	res.steering.ProbePassed(time.Now())
	if s.s.Stats().OwnDNS != 0 {
		t.Fatal("ownDNS before any flow")
	}
	names := []string{"www.example.org", "accounts.google.com", "dns.google"}
	var batch [][]byte
	for i, name := range names {
		batch = append(batch, tlsSegment(uint16(51000+i), clientHelloRecords(t, name)))
	}
	if err := engine.WriteBatch(encodeTestBatch(batch...)); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	var outbound [][]byte
	for _, p := range sink.outbound {
		// The resolver's DoH prewarm (its SYN to the bootstrap address 192.0.2.1) is the core's own flow, not one of
		// the device's.
		if len(p) >= 20 && p[0]>>4 == 4 && string(p[16:20]) == string([]byte{192, 0, 2, 1}) {
			continue
		}
		outbound = append(outbound, p)
	}
	sink.mu.Unlock()
	if len(outbound) != len(names) {
		t.Fatalf("%d packets reached the tunnel", len(outbound))
	}
	for i, p := range outbound {
		if p[33] != 0x18 || !strings.Contains(string(p), names[i]) {
			t.Errorf("%s: flags %#x, rewritten", names[i], p[33])
		}
	}
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 51010)
	binary.BigEndian.PutUint16(tcp[2:4], 853)
	binary.BigEndian.PutUint32(tcp[4:8], 1000)
	tcp[12], tcp[13] = 5<<4, 0x02 // SYN
	_ = engine.WriteBatch(encodeTestBatch(testIPv4("172.16.0.2", "93.184.216.34", protocolTCP, tcp)))
	if st := s.s.Stats(); st.OwnDNS != 1 || st.Gates["tls"].Checked != 3 || st.Gates["tls"].Blocked != 0 {
		t.Fatalf("ownDNS %d, tls %+v: the armed steering did not refuse port 853 alone", st.OwnDNS, st.Gates["tls"])
	}
}

// ServicesJSON names the service ids the report carries, for the app's 放行 list bound to (id, name).
func TestShieldServicesJSON(t *testing.T) {
	s, err := NewShield(`{"mode":"standard"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	type service struct {
		ID       uint16 `json:"id"`
		Name     string `json:"name"`
		Category string `json:"category"`
		Verified bool   `json:"verified"`
	}
	// A module catalogue in force: the shield started under it lists it for its whole life; TrackerServicesJSON
	// follows the catalogue in force.
	module := &trackerdata.Catalog{Services: []trackerdata.Service{
		{ID: 1, Name: "renamed in the module", Category: trackerdata.Ads, Tier: trackerdata.TierVerified, Suffixes: []string{"ads.module-test.example"}},
		{ID: 900, Name: "added by the module", Category: trackerdata.Analytics, Tier: trackerdata.TierDocumented, Suffixes: []string{"m.module-test.example"}},
	}}
	shield.UseCatalog(module, 7)
	t.Cleanup(func() { shield.UseCatalog(nil, 0) })
	moduleShield, err := NewShield(`{"mode":"standard"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer moduleShield.Close()
	want := `[{"id":1,"name":"renamed in the module","category":"ads","verified":true},{"id":900,"name":"added by the module","category":"analytics","verified":false}]`
	if got := moduleShield.ServicesJSON(); got != want {
		t.Fatalf("the module shield lists %s", got)
	}
	if got := TrackerServicesJSON(); got != want {
		t.Fatalf("the catalogue in force lists %s", got)
	}
	shield.UseCatalog(nil, 0)
	if got := moduleShield.ServicesJSON(); got != want {
		t.Fatalf("after the module was dropped the shield lists %s", got)
	}
	if TrackerServicesJSON() == want {
		t.Fatal("TrackerServicesJSON did not return to the built-in")
	}
	for _, list := range []string{s.ServicesJSON(), TrackerServicesJSON()} {
		var services []service
		if err := json.Unmarshal([]byte(list), &services); err != nil {
			t.Fatal(err)
		}
		builtin := trackerdata.Builtin()
		if len(services) != len(builtin.Services) {
			t.Fatalf("%d services, the built-in has %d", len(services), len(builtin.Services))
		}
		for _, sv := range services {
			want := builtin.Service(sv.ID)
			if want == nil || sv.Name != want.Name || sv.Name == "" || sv.Category != want.Category.Code() || sv.Verified != want.Verified() {
				t.Fatalf("service %+v", sv)
			}
		}
	}
}

// A control message with the largest 放行 list the shield keeps (shield.MaxAllowed pairs) is applied, not refused
// whole by the byte cap.
func TestShieldControlLargeAllowed(t *testing.T) {
	s, err := NewShield(`{"mode":"standard"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var b strings.Builder
	b.WriteString(`{"rev":1,"pause":60,"allowed":[`)
	for i := range shield.MaxAllowed {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"id":%d,"name":"%s"}`, i+1, strings.Repeat("服", 20)) // 60-byte names
	}
	b.WriteString(`]}`)
	if ok, err := s.Control(b.String()); !ok || err != nil {
		t.Fatalf("a %d-byte control with %d pairs: %v %v", b.Len(), shield.MaxAllowed, ok, err)
	}
	if !strings.Contains(s.StatsJSON(), `"state":"paused"`) {
		t.Fatal("the pause in a large control was lost")
	}
}

// C8's steering reaches the shield whichever is attached first, the resolver or the shield; a shield with no
// resolver on its engine refuses nothing.
func TestShieldSteeringEitherOrder(t *testing.T) {
	syn853 := func(port uint16) []byte {
		tcp := make([]byte, 20)
		binary.BigEndian.PutUint16(tcp[0:2], port)
		binary.BigEndian.PutUint16(tcp[2:4], 853)
		binary.BigEndian.PutUint32(tcp[4:8], 1000)
		tcp[12], tcp[13] = 5<<4, 0x02 // SYN
		return testIPv4("172.16.0.2", "93.184.216.34", protocolTCP, tcp)
	}
	for _, resolverFirst := range []bool{true, false} {
		res, err := NewResolver(`{"stage":"serve","mode":"standard","doh":"https://dns.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","steer":true}`)
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewShield(`{"mode":"standard"}`)
		if err != nil {
			t.Fatal(err)
		}
		engine, sink := NewEngine(), newQueueTunnel()
		open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
		if err := engine.start(1280, packetPolicy{}, open); err != nil {
			t.Fatal(err)
		}
		if resolverFirst {
			res.Attach(engine)
			engine.SetShield(s)
		} else {
			engine.SetShield(s)
			_ = engine.WriteBatch(encodeTestBatch(syn853(52000))) // no resolver yet: nothing refused
			if s.s.Stats().OwnDNS != 0 {
				t.Fatal("refused with no resolver attached")
			}
			res.Attach(engine)
		}
		res.steering.ProbePassed(time.Now())
		_ = engine.WriteBatch(encodeTestBatch(syn853(52001)))
		if got := s.s.Stats().OwnDNS; got != 1 {
			t.Errorf("resolver first %v: ownDNS %d, steering not on", resolverFirst, got)
		}
		engine.Stop()
		s.Close()
		res.Close()
	}
}

// The per-call steering lookup allocates nothing (the gate calls it for every new flow).
func TestComposerSteererAllocations(t *testing.T) {
	res, err := NewResolver(`{"stage":"serve","mode":"standard","doh":"https://dns.test/q","bootstrap":["192.0.2.1"],"r4":"198.19.255.53","local4":"10.7.0.2","steer":true}`)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	engine := NewEngine()
	res.Attach(engine)
	l := &composerSteerer{composerOf(engine)}
	name := []byte("dns.example")
	if n := testing.AllocsPerRun(100, func() { l.FlowStarted(); l.RefusePort(853); l.RefuseListed(name) }); n != 0 {
		t.Fatalf("%v allocations per call", n)
	}
}
