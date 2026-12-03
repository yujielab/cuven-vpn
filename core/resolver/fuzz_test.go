package resolver

import (
	"bytes"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// FuzzDNSQuery: any bytes sent to the resolver as a UDP query neither panic (a panic would show as a fault) nor
// produce anything but a well-formed DNS answer.
func FuzzDNSQuery(f *testing.F) {
	f.Add(clientQuery{id: 1, name: "example.com.", qtype: dnsmessage.TypeA}.build(f))
	f.Add(clientQuery{id: 2, name: "x.example.", qtype: dnsmessage.TypeHTTPS, edns: true, do: true,
		options: []dnsmessage.Option{{Code: optionECS, Data: []byte{0, 1, 0, 0}}}}.build(f))
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1})
	up := &fakeUpstream{}
	f.Fuzz(func(t *testing.T, msg []byte) {
		r := newTest(t, up, func(c *Config) { c.Filter = &testFilter{block: map[string]bool{"example.com": true}} })
		r.Intercept(udpPacket(client, netip.AddrPortFrom(r4, 53), msg))
		settle(r)
		if p := r.TryNext(); p != nil {
			var ip ipPacket
			if !parseIP(p, &ip) || !validChecksum(p) {
				t.Fatal("bad answer packet")
			}
			// Our own reader: dnsmessage refuses some legal names (a label holding a dot) that are echoed as sent.
			h, err := readHeader(ip.payload)
			if err != nil || !h.response || len(msg) >= 2 && h.id != be16(msg) {
				t.Fatalf("answer header %+v %v", h, err)
			}
			var m message
			if h.qd == 1 && parse(ip.payload, &m) != nil {
				t.Fatalf("answer with a question does not parse: %x", ip.payload)
			}
		}
		if r.Faulted() {
			t.Fatal("the resolver faulted")
		}
	})
}

// settle waits until no query of r is in flight.
func settle(r *Resolver) {
	for deadline := time.Now().Add(time.Second); len(r.sem) > 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Microsecond)
	}
}

// FuzzDNSAnswer: any bytes from the upstream neither panic nor reach the client unless they answer its question.
func FuzzDNSAnswer(f *testing.F) {
	q := clientQuery{id: 9, name: "example.com.", qtype: dnsmessage.TypeA, edns: true}.build(f)
	var m message
	_ = parse(q, &m)
	prepared := prepareQuery(nil, q, &m)
	for _, spec := range []answerSpec{{records: 2, pad: true}, {records: 1, optFirst: true}, {noOPT: true}, {extRCode: true}} {
		a, _ := buildAnswer(prepared, spec)
		f.Add(a)
	}
	f.Fuzz(func(t *testing.T, answer []byte) {
		up := &fakeUpstream{answer: func([]byte) ([]byte, error) { return answer, nil }}
		r := newTest(t, up, nil)
		r.Intercept(udpPacket(client, netip.AddrPortFrom(r4, 53), q))
		settle(r)
		p := r.TryNext()
		if p == nil {
			t.Fatal("no answer at all in 标准")
		}
		var ip ipPacket
		parseIP(p, &ip)
		var got dnsmessage.Message
		if err := got.Unpack(ip.payload); err != nil {
			// A server's message we pass on unchanged may be one dnsmessage cannot unpack; it must still be an
			// answer to the question.
			var gm message
			if parse(ip.payload, &gm) != nil || be16(ip.payload) != 9 {
				t.Fatalf("answer neither parses nor is ours: %v", err)
			}
			return
		}
		if got.Header.ID != 9 || len(got.Questions) != 1 || got.Questions[0].Name.String() != "example.com." || !bytes.Equal(ip.payload[12:29], q[12:29]) {
			t.Fatalf("answer to another question: %+v", got)
		}
		if r.Faulted() {
			t.Fatal("the resolver faulted")
		}
	})
}

// TestFidelityCorpus is DESIGN13 §3.4's oracle (c) on a synthetic corpus (the Lab's recorded answers do not exist
// yet; this corpus is generated, said so in the report): 10,000 answers of mixed types, sizes and EDNS states, with
// and without client EDNS. The client must receive the server's answer with only the ID and the EDNS record changed,
// truncated only above its limit; HTTPS/SVCB records, ech included, are byte for byte the server's.
func TestFidelityCorpus(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 4))
	var current []byte
	up := &fakeUpstream{answer: func([]byte) ([]byte, error) { return current, nil }}
	r := newTest(t, up, nil)
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeTXT, dnsmessage.TypeCNAME}
	var truncated, full, ednsClients int
	for i := range 10000 {
		qt := types[rng.IntN(len(types))]
		cq := clientQuery{id: uint16(rng.Uint32()), name: "host" + itoa(i%977) + ".example.", qtype: qt,
			edns: rng.IntN(2) == 0, udpSize: []uint16{512, 1232, 4096}[rng.IntN(3)], do: rng.IntN(4) == 0}
		if cq.edns {
			ednsClients++
		}
		msg := cq.build(t)
		var m message
		if err := parse(msg, &m); err != nil {
			t.Fatal(err)
		}
		server, recordBytes := corpusAnswer(t, rng, prepareQuery(nil, msg, &m), qt)
		current = server
		got := ask(t, r, client, r4, msg, wait)
		a := parseMsg(t, got)
		if a.Header.ID != cq.id {
			t.Fatalf("%d: ID %d", i, a.Header.ID)
		}
		// The client sees an OPT record only if it sent one; a server that answered without one is passed as is.
		var sm message
		_ = parse(server, &sm)
		if (findOPT(a) != nil) != (cq.edns && (sm.opt.present || a.Header.Truncated)) {
			t.Fatalf("%d: client EDNS %v, server OPT %v, answer OPT %v", i, cq.edns, sm.opt.present, findOPT(a) != nil)
		}
		if opt := findOPT(a); opt != nil && hasOption(opt, optionPadding) {
			t.Fatalf("%d: padding reached the client", i)
		}
		limit := clientLimit(&m)
		if a.Header.Truncated {
			truncated++
			if len(recordBytes) == 0 || len(a.Answers) != 0 {
				t.Fatalf("%d: wrongly truncated", i)
			}
			continue
		}
		full++
		if len(got) > limit {
			t.Fatalf("%d: %d bytes over the client's limit %d", i, len(got), limit)
		}
		// The answer and authority sections are the server's bytes.
		if !bytes.Contains(got, recordBytes) {
			t.Fatalf("%d: records changed", i)
		}
		if got[2]&0x7f != server[2]&0x7f || got[3]&0xf0 != server[3]&0xf0 {
			t.Fatalf("%d: flags changed", i)
		}
	}
	t.Logf("10000 answers: %d full, %d truncated, %d EDNS clients", full, truncated, ednsClients)
	if truncated == 0 || full == 0 {
		t.Fatal("the corpus does not exercise both paths")
	}
}

// corpusAnswer builds a server answer for query and returns it with the bytes of its answer and authority sections.
func corpusAnswer(t testing.TB, rng *rand.Rand, query []byte, qt dnsmessage.Type) ([]byte, []byte) {
	var p dnsmessage.Parser
	h, _ := p.Start(query)
	question, _ := p.Question()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, AuthenticData: rng.IntN(3) == 0})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(question)
	start := len(mustFinishCopy(&b))
	_ = b.StartAnswers()
	rh := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: uint32(rng.IntN(3600))}
	n := rng.IntN(40)
	for i := range n {
		switch qt {
		case dnsmessage.TypeA:
			_ = b.AResource(rh, dnsmessage.AResource{A: [4]byte{byte(i), 1, 2, 3}})
		case dnsmessage.TypeAAAA:
			_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 15: byte(i)}})
		case dnsmessage.TypeTXT:
			_ = b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{string(bytes.Repeat([]byte{'t'}, rng.IntN(200)+1))}})
		case dnsmessage.TypeCNAME:
			_ = b.CNAMEResource(rh, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias" + itoa(i) + ".cdn.example.")})
		case dnsmessage.TypeHTTPS:
			ech := bytes.Repeat([]byte{0xec}, rng.IntN(300)+20)
			_ = b.HTTPSResource(rh, dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("."),
				Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamALPN, Value: []byte{2, 'h', '2'}}, {Key: dnsmessage.SVCParamECH, Value: ech}}}})
		}
	}
	if n == 0 {
		_ = b.StartAuthorities()
		_ = b.SOAResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example."), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("h.example."), Serial: 1, MinTTL: 60})
	}
	records := mustFinishCopy(&b)[start:]
	if rng.IntN(5) != 0 {
		_ = b.StartAdditionals()
		var oh dnsmessage.ResourceHeader
		_ = oh.SetEDNS0(1232, dnsmessage.RCodeSuccess, rng.IntN(2) == 0)
		var opts []dnsmessage.Option
		if rng.IntN(2) == 0 {
			opts = append(opts, dnsmessage.Option{Code: optionPadding, Data: make([]byte, rng.IntN(400))})
		}
		_ = b.OPTResource(oh, dnsmessage.OPTResource{Options: opts})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg, records
}

// mustFinishCopy returns the bytes built so far without ending b.
func mustFinishCopy(b *dnsmessage.Builder) []byte {
	c := *b
	msg, _ := c.Finish()
	// Finish fixes the header counts; only the length up to now is used.
	return msg
}
