package doh

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/doh/dohtest"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
	"golang.org/x/net/dns/dnsmessage"
)

// svcbAnswer answers a _dns.resolver.arpa query with the given SVCB records.
func svcbAnswer(t testing.TB, query []byte, records ...dnsmessage.SVCBResource) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := p.Question()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	for _, r := range records {
		if err := b.SVCBResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 300}, r); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func alpn(protocols ...string) []byte {
	var b []byte
	for _, p := range protocols {
		b = append(b, byte(len(p)))
		b = append(b, p...)
	}
	return b
}

func TestParseDesignations(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.1")
	q, _ := ddrQuery()
	answer := svcbAnswer(t, q,
		dnsmessage.SVCBResource{Priority: 2, Target: dnsmessage.MustNewName("dot.example."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: alpn("dot")}}},
		dnsmessage.SVCBResource{Priority: 0, Target: dnsmessage.MustNewName("alias.example.")},
		dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("dns.test."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: alpn("h2", "h3")},
			{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1, 192, 0, 2, 2}},
			{Key: dnsmessage.SVCParamDOHPath, Value: []byte("/dns-query{?dns}")}}},
		dnsmessage.SVCBResource{Priority: 3, Target: dnsmessage.MustNewName("nopath.example."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: alpn("h2")}}},
		dnsmessage.SVCBResource{Priority: 4, Target: dnsmessage.MustNewName("port.example."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: alpn("h2")},
			{Key: dnsmessage.SVCParamPort, Value: []byte{0x20, 0xfb}},
			{Key: dnsmessage.SVCParamDOHPath, Value: []byte("/q{?dns}")}}},
	)
	ds, err := parseDesignations(answer, server)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 || ds[0].URL != "https://dns.test/dns-query" || ds[1].URL != "https://port.example:8443/q" {
		t.Fatalf("designations %+v", ds)
	}
	if len(ds[0].Bootstrap) != 2 || ds[0].Bootstrap[0] != server || ds[0].VerifyIP != server {
		t.Fatalf("bootstrap %+v", ds[0])
	}
	if _, err := parseDesignations(svcbAnswer(t, q), server); err == nil {
		t.Error("an empty answer gave a designation")
	}
}

// TestDiscoverVerified: discovery through the plain server inside the tunnel, then a client that accepts the
// designated resolver only when its certificate covers the plain server's address.
func TestDiscoverVerified(t *testing.T) {
	stack, peer := tunneltest.Pair(t, server4, plainServer)
	dohtest.Serve(t, peer, server4, func(q []byte) []byte { return answer(q) })
	dohtest.ServePlain(t, peer, plainServer, func(q []byte) []byte {
		return svcbAnswer(t, q, dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("dns.test."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: alpn("h2")},
			{Key: dnsmessage.SVCParamIPv4Hint, Value: server4.AsSlice()},
			{Key: dnsmessage.SVCParamDOHPath, Value: []byte("/dns-query{?dns}")}}})
	})
	pool, _ := dohtest.Cert(t)
	for _, c := range []struct {
		plain  netip.Addr
		verify netip.Addr
		ok     bool
	}{
		{plainServer, server4, true},      // the certificate covers 192.0.2.1
		{plainServer, plainServer, false}, // it does not cover 192.0.2.53
	} {
		plain, err := NewPlain(netip.AddrPortFrom(c.plain, 53), stack)
		if err != nil {
			t.Fatal(err)
		}
		ds, err := Discover(context.Background(), plain)
		if err != nil || len(ds) != 1 {
			t.Fatalf("discover: %v %v", ds, err)
		}
		client, err := New(Config{URL: ds[0].URL, Bootstrap: ds[0].Bootstrap[1:], Stack: stack, RootCAs: pool, VerifyIP: c.verify})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Exchange(context.Background(), query(1, 40), nil)
		client.Close()
		if (err == nil) != c.ok {
			t.Errorf("verify %s: err %v", c.verify, err)
		}
	}
}

var plainServer = netip.MustParseAddr("192.0.2.53")

func TestDiscoverSkipsPrivate(t *testing.T) {
	stack, _ := tunneltest.Pair(t, server4)
	for _, a := range []string{"10.0.0.1", "192.168.1.1", "fd00::1", "127.0.0.1"} {
		plain, err := NewPlain(netip.AddrPortFrom(netip.MustParseAddr(a), 53), stack)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Discover(context.Background(), plain); err != errPrivateServer {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// TestDesignationLimits (the lead's review): only public unicast hints, at most four per family, at most four
// designations, and no IP-literal target.
func TestDesignationLimits(t *testing.T) {
	server := netip.MustParseAddr("192.0.2.1")
	q, _ := ddrQuery()
	hints := []byte{10, 0, 0, 1, 127, 0, 0, 1, 0, 0, 0, 0, 198, 19, 255, 53, 100, 64, 0, 1, 240, 0, 0, 1}
	for i := range 6 {
		hints = append(hints, 198, 51, 100, byte(i+1))
	}
	var records []dnsmessage.SVCBResource
	for i := range 6 {
		records = append(records, dnsmessage.SVCBResource{Priority: uint16(i + 1), Target: dnsmessage.MustNewName("r" + strconv.Itoa(i) + ".example."), Params: []dnsmessage.SVCParam{
			{Key: dnsmessage.SVCParamALPN, Value: alpn("h2")},
			{Key: dnsmessage.SVCParamIPv4Hint, Value: hints},
			{Key: dnsmessage.SVCParamDOHPath, Value: []byte("/q{?dns}")}}})
	}
	records = append(records, dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("203.0.113.9."), Params: []dnsmessage.SVCParam{
		{Key: dnsmessage.SVCParamALPN, Value: alpn("h2")}, {Key: dnsmessage.SVCParamDOHPath, Value: []byte("/q")}}})
	ds, err := parseDesignations(svcbAnswer(t, q, records...), server)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != maxDesignations {
		t.Fatalf("%d designations", len(ds))
	}
	for _, d := range ds {
		if strings.Contains(d.URL, "203.0.113.9") {
			t.Fatal("an IP-literal target was kept")
		}
		// The oracle is literal, not specialHint: 10/8, 127/8, 0/8, 198.18/15, 100.64/10 and 240/4 are all skipped,
		// and the first four public hints kept.
		want := []netip.Addr{server, netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"),
			netip.MustParseAddr("198.51.100.3"), netip.MustParseAddr("198.51.100.4")}
		if !slices.Equal(d.Bootstrap, want) {
			t.Fatalf("bootstrap %v, want %v", d.Bootstrap, want)
		}
	}
}
