package resolver

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	r4     = netip.MustParseAddr("198.19.255.53")
	r6     = netip.MustParseAddr("fd00:7::53")
	dev4   = netip.MustParseAddr("10.7.0.2")
	dev6   = netip.MustParseAddr("fd00:7::2")
	client = netip.AddrPortFrom(dev4, 51000)
)

// clientQuery describes a query a test device sends.
type clientQuery struct {
	id      uint16
	name    string
	qtype   dnsmessage.Type
	edns    bool
	udpSize uint16
	do      bool
	options []dnsmessage.Option
}

func (q clientQuery) build(t testing.TB) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: q.id, RecursionDesired: true})
	_ = b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(q.name), Type: q.qtype, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if q.edns {
		_ = b.StartAdditionals()
		var rh dnsmessage.ResourceHeader
		size := q.udpSize
		if size == 0 {
			size = 1232
		}
		if err := rh.SetEDNS0(int(size), dnsmessage.RCodeSuccess, q.do); err != nil {
			t.Fatal(err)
		}
		if err := b.OPTResource(rh, dnsmessage.OPTResource{Options: q.options}); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// udpPacket wraps a DNS message in a UDP packet from client to the resolver address dst.
func udpPacket(from, to netip.AddrPort, payload []byte) []byte {
	return appendUDP(nil, from, to, payload)
}

// fakeUpstream answers prepared queries; it stands for core/doh in unit tests.
type fakeUpstream struct {
	mu      sync.Mutex
	queries [][]byte
	// answer builds the answer to a query; nil uses standardAnswer.
	answer func(q []byte) ([]byte, error)
	delay  time.Duration
	block  chan struct{}
	calls  atomic.Int64
}

var errUpstream = errors.New("upstream down")

func (f *fakeUpstream) Exchange(ctx context.Context, query, buf []byte) ([]byte, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.queries = append(f.queries, append([]byte(nil), query...))
	f.mu.Unlock()
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	build := f.answer
	if build == nil {
		build = standardAnswer
	}
	a, err := build(query)
	if err != nil {
		return nil, err
	}
	return append(buf[:0], a...), nil
}

func (f *fakeUpstream) last() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.queries) == 0 {
		return nil
	}
	return f.queries[len(f.queries)-1]
}

// standardAnswer answers A with two records, AAAA with one, anything else with no data; it echoes the query's EDNS
// with a padding option, as Cloudflare does.
func standardAnswer(q []byte) ([]byte, error) {
	return buildAnswer(q, answerSpec{records: 2, pad: true})
}

type answerSpec struct {
	records  int
	pad      bool
	noOPT    bool
	optFirst bool // put the OPT record before a glue record (not last)
	extRCode bool
	rcode    dnsmessage.RCode
	txtSize  int // for TXT: one record of this many bytes
}

func buildAnswer(q []byte, spec answerSpec) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil, err
	}
	question, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: spec.rcode})
	_ = b.StartQuestions()
	_ = b.Question(question)
	_ = b.StartAnswers()
	rh := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 300}
	for i := range spec.records {
		switch question.Type {
		case dnsmessage.TypeA:
			_ = b.AResource(rh, dnsmessage.AResource{A: [4]byte{93, 184, 216, byte(i)}})
		case dnsmessage.TypeAAAA:
			_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0xd, 0xb8, 15: byte(i)}})
		case dnsmessage.TypeTXT:
			txt := make([]string, 0, spec.txtSize/255+1)
			for left := spec.txtSize; left > 0; left -= 255 {
				txt = append(txt, string(make([]byte, min(left, 255))))
			}
			_ = b.TXTResource(rh, dnsmessage.TXTResource{TXT: txt})
		}
	}
	_ = b.StartAdditionals()
	glue := func() {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("ns.example."), Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
	}
	if spec.optFirst {
		writeOPT(&b, spec)
		glue()
	} else if !spec.noOPT {
		writeOPT(&b, spec)
	}
	return b.Finish()
}

func writeOPT(b *dnsmessage.Builder, spec answerSpec) {
	var rh dnsmessage.ResourceHeader
	rcode := dnsmessage.RCodeSuccess
	if spec.extRCode {
		rcode = dnsmessage.RCode(16) // BADVERS
	}
	_ = rh.SetEDNS0(1232, rcode, false)
	var opts []dnsmessage.Option
	if spec.pad {
		opts = append(opts, dnsmessage.Option{Code: optionPadding, Data: make([]byte, 40)})
	}
	opts = append(opts, dnsmessage.Option{Code: 15, Data: []byte{0, 0}}) // an extended DNS error, kept
	_ = b.OPTResource(rh, dnsmessage.OPTResource{Options: opts})
}

// newTest builds a resolver serving r4 and r6 with up as its upstream.
func newTest(t testing.TB, up Upstream, mutate func(*Config)) *Resolver {
	t.Helper()
	// The answer cache is off here: these tests look at what each upstream answer becomes (cache_test.go covers the
	// cache).
	cfg := Config{Addresses: []netip.Addr{r4, r6}, Upstream: up, Encrypted: true, DisableCache: true}
	if mutate != nil {
		mutate(&cfg)
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

// ask sends one UDP query and returns the DNS answer the device receives, or nil after wait.
func ask(t testing.TB, r *Resolver, from netip.AddrPort, to netip.Addr, msg []byte, wait time.Duration) []byte {
	t.Helper()
	if !r.Intercept(udpPacket(from, netip.AddrPortFrom(to, 53), msg)) {
		t.Fatal("query to the resolver not intercepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	packet, err := r.Next(ctx)
	if err != nil {
		return nil
	}
	var p ipPacket
	if !parseIP(packet, &p) || p.proto != protoUDP {
		t.Fatal("answer is not a UDP packet")
	}
	if p.src != to.Unmap() || p.srcPort != 53 || p.dst != from.Addr() || p.dstPort != from.Port() {
		t.Fatalf("answer from %s:%d to %s:%d", p.src, p.srcPort, p.dst, p.dstPort)
	}
	if !validChecksum(packet) {
		t.Fatal("answer has a bad checksum")
	}
	return append([]byte(nil), p.payload...)
}

// validChecksum checks the IPv4 header and UDP or TCP checksums of packet.
func validChecksum(packet []byte) bool {
	var p ipPacket
	if !parseIP(packet, &p) {
		return false
	}
	if packet[0]>>4 == 4 && fold(checksum(0, packet[:20])) != 0 {
		return false
	}
	return fold(checksum(pseudoSum(p.src, p.dst, p.proto, len(p.transport)), p.transport)) == 0
}

func parseMsg(t testing.TB, msg []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil {
		t.Fatalf("unpack %x: %v", msg, err)
	}
	return m
}

func findOPT(m dnsmessage.Message) *dnsmessage.Resource {
	for i := range m.Additionals {
		if m.Additionals[i].Header.Type == dnsmessage.TypeOPT {
			return &m.Additionals[i]
		}
	}
	return nil
}

func hasOption(r *dnsmessage.Resource, code uint16) bool {
	for _, o := range r.Body.(*dnsmessage.OPTResource).Options {
		if o.Code == code {
			return true
		}
	}
	return false
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
