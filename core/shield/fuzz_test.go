package shield

import (
	"bytes"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// FuzzGate feeds arbitrary TCP payloads (as one segment, then split in two out of order) and UDP payloads through
// Outbound: no panic, no fault, and a packet is either forwarded unchanged, forwarded as a reset of the same length,
// or dropped.
func FuzzGate(f *testing.F) {
	f.Add(realHello(f, "inapps.appsflyer.com", false), uint16(300))
	f.Add(realHello(f, "example.org", true), uint16(700))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: hm.baidu.com\r\n\r\n"), uint16(10))
	f.Add([]byte{0x16, 3, 1, 0, 4, 1, 0, 0, 0}, uint16(2))
	s, _ := testShield(f, Config{DNSInPlace: true, CNAME: true})
	port := uint16(1)
	f.Fuzz(func(t *testing.T, payload []byte, cut uint16) {
		if len(payload) > 4000 {
			return
		}
		port++
		check := func(packet []byte) {
			original := bytes.Clone(packet)
			v := s.Outbound(packet)
			if s.fault.Load() {
				t.Fatal("fault")
			}
			if v == Forward && !bytes.Equal(packet, original) {
				var p pkt
				if !parse(packet, &p) || p.flags&tcpRST == 0 || len(packet) != len(original) || !checksumOK(packet) {
					t.Fatal("forwarded a changed packet that is not a valid reset")
				}
			}
		}
		check(tcpPacket(device4, server4, port, 443, 1000, 1, tcpACK, payload))
		c := int(cut) % (len(payload) + 1)
		port++
		check(tcpPacket(device4, server4, port, 443, 1000+uint32(c), 1, tcpACK, payload[c:]))
		check(tcpPacket(device4, server4, port, 443, 1000, 1, tcpACK, payload[:c]))
		check(udpPacket(device6, server6, port, 53, payload))
		check(udpPacket(device6, server6, port, 443, append(bytes.Repeat([]byte{0xc3}, 1), append(payload, make([]byte, 1200)...)...)))
		s.DevicePackets()
	})
}

func FuzzHTTP1(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a.example:80\r\n\r\n"))
	f.Add([]byte("CONNECT a.example:443 HTTP/1.1\r\n\r\n"))
	f.Add([]byte("POST / HTTP/1.1\r\nX: y\r\nHOST:\t[::1]:80 \r\n"))
	f.Fuzz(func(t *testing.T, head []byte) {
		host, ok := httpHost(head)
		if ok && (len(host) == 0 || !bytes.Contains(head, host)) {
			t.Fatalf("host %q not from the head", host)
		}
	})
}

// FuzzDNSQuery and FuzzDNSAnswer: the in-place reader never panics, agrees with x/net's parser on the question name
// where both read it, and the layers never fault.
func FuzzDNSQuery(f *testing.F) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("ulogs.umeng.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	msg, _ := b.Finish()
	f.Add(msg)
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	s, _ := testShield(f, Config{DNSInPlace: true})
	var slot [MaxName]byte
	f.Fuzz(func(t *testing.T, msg []byte) {
		var m dnsMessage
		n, ok := readQuestion(msg, &m, &slot)
		var parser dnsmessage.Parser
		if _, err := parser.Start(msg); err == nil && ok {
			if q, err := parser.Question(); err == nil && !bytes.ContainsAny(slot[:n], ".\\") {
				want := q.Name.String()
				if want == "." {
					want = ""
				}
				got := string(slot[:n])
				if want != "" && got+"." != want {
					t.Fatalf("reader %q, x/net %q", got, want)
				}
			}
		}
		s.Outbound(udpPacket(device4, []byte{8, 8, 8, 8}, 1000, 53, msg))
		if s.fault.Load() {
			t.Fatal("fault")
		}
		s.DevicePackets()
	})
}

func FuzzDNSAnswer(f *testing.F) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("m.shop.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("m.shop.example."), Class: dnsmessage.ClassINET},
		dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("x.omtrdc.net.")})
	msg, _ := b.Finish()
	f.Add(msg)
	s, _ := testShield(f, Config{CNAME: true})
	f.Fuzz(func(t *testing.T, msg []byte) {
		s.Inbound(udpPacket([]byte{8, 8, 8, 8}, device4, 53, 1000, msg))
		if s.fault.Load() {
			t.Fatal("fault")
		}
		s.DevicePackets()
	})
}
