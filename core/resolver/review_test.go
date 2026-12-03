package resolver

// Regression test from the adversarial review (finding 3): a FIN queued behind window-limited data must not end the
// connection before the data is sent and acknowledged.

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func (d *tcpDevice) sendWin(flags byte, win uint16, data []byte) {
	length := tcpHeaderLen + len(data)
	b := appendIPHeader(nil, d.from.Addr(), d.to.Addr(), protoTCP, length)
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, d.from.Port())
	b = binary.BigEndian.AppendUint16(b, d.to.Port())
	b = binary.BigEndian.AppendUint32(b, d.seq)
	b = binary.BigEndian.AppendUint32(b, d.ack)
	b = append(b, byte(tcpHeaderLen/4)<<4, flags, byte(win>>8), byte(win), 0, 0, 0, 0)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[start+16:], fold(checksum(pseudoSum(d.from.Addr(), d.to.Addr(), protoTCP, length), b[start:])))
	d.r.Intercept(b)
	d.seq += uint32(len(data))
	if flags&(tcpSYN|tcpFIN) != 0 {
		d.seq++
	}
}

func TestTCPSmallWindowAnswerThenFIN(t *testing.T) {
	up := &fakeUpstream{answer: func(q []byte) ([]byte, error) {
		time.Sleep(50 * time.Millisecond)
		return buildAnswer(q, answerSpec{records: 1, txtSize: 3000})
	}}
	r := newTest(t, up, nil)
	d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 40001), to: netip.AddrPortFrom(r4, 53)}
	d.connect()
	q := clientQuery{id: 1, name: "big.example.", qtype: dnsmessage.TypeTXT}.build(t)
	d.sendWin(tcpACK|tcpPSH|tcpFIN, 1000, framed(q))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for !d.fin && !d.rst {
		p, err := r.Next(ctx)
		if err != nil {
			break
		}
		var ip ipPacket
		parseIP(p, &ip)
		tcp := ip.transport
		fl := tcp[13]
		seq := binary.BigEndian.Uint32(tcp[4:])
		if fl&tcpRST != 0 {
			d.rst = true
			break
		}
		if seq == d.ack {
			d.got = append(d.got, ip.payload...)
			d.ack += uint32(len(ip.payload))
			if fl&tcpFIN != 0 {
				d.ack++
				d.fin = true
			}
		}
		if len(ip.payload) > 0 {
			d.sendWin(tcpACK, 1000, nil)
		}
	}
	d.sendWin(tcpACK, 1000, nil) // acknowledge the FIN
	r.tcp.mu.Lock()
	open := len(r.tcp.conns)
	r.tcp.mu.Unlock()
	t.Logf("received %d stream bytes, fin=%v rst=%v, conns=%d", len(d.got), d.fin, d.rst, open)
	if len(d.messages()) != 1 || !d.fin || d.rst || open != 0 {
		t.Errorf("answer lost or connection not closed: %d bytes, fin %v, rst %v, %d open", len(d.got), d.fin, d.rst, open)
	}
}

// TestHugeAnswerOverUDP (the lead's review of cb1f11a): a client advertising EDNS 65535 asks for an answer near the
// largest DNS message. Over UDP it must get TC=1 within 1232 bytes, a well-formed packet; over TCP the whole answer.
func TestHugeAnswerOverUDP(t *testing.T) {
	up := &fakeUpstream{answer: func(q []byte) ([]byte, error) { return buildAnswer(q, answerSpec{records: 1, txtSize: 64000}) }}
	r := newTest(t, up, nil)
	raw := ask(t, r, client, r4, clientQuery{id: 9, name: "huge.example.", qtype: dnsmessage.TypeTXT, edns: true, udpSize: 65535}.build(t), wait)
	a := parseMsg(t, raw)
	if !a.Header.Truncated || len(raw) > maxUDPAnswer {
		t.Fatalf("UDP answer of %d bytes, truncated %v", len(raw), a.Header.Truncated)
	}
	d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 40100), to: netip.AddrPortFrom(r4, 53)}
	d.connect()
	d.send(tcpACK|tcpPSH, framed(clientQuery{id: 10, name: "huge.example.", qtype: dnsmessage.TypeTXT}.build(t)))
	d.receive(5*time.Second, func() bool { return len(d.messages()) == 1 })
	if msgs := d.messages(); len(msgs) != 1 || msgs[0].Header.Truncated || len(msgs[0].Answers) != 1 {
		t.Fatalf("TCP answer %+v", msgs)
	}
	// appendUDP refuses what no IP packet can carry.
	if appendUDP(nil, client, netip.AddrPortFrom(r4, 53), make([]byte, maxIPPayload+1)) != nil {
		t.Fatal("appendUDP built an oversized packet")
	}
}

// adoptedSeg builds a device → collector TCP segment, with a timestamp option when ts is set.
func adoptedSeg(seq, ack uint32, flags byte, data string, ts bool) []byte {
	from, to := netip.AddrPortFrom(dev4, 41000), netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 80)
	var opts []byte
	if ts {
		opts = []byte{1, 1, 8, 10, 0, 0, 0x10, 0, 0, 0, 0x20, 0}
	}
	length := tcpHeaderLen + len(opts) + len(data)
	b := appendIPHeader(nil, from.Addr(), to.Addr(), protoTCP, length)
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, from.Port())
	b = binary.BigEndian.AppendUint16(b, to.Port())
	b = binary.BigEndian.AppendUint32(b, seq)
	b = binary.BigEndian.AppendUint32(b, ack)
	b = append(b, byte((tcpHeaderLen+len(opts))/4)<<4, flags, 0xff, 0xff, 0, 0, 0, 0)
	b = append(b, opts...)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[start+16:], fold(checksum(pseudoSum(from.Addr(), to.Addr(), protoTCP, length), b[start:])))
	return b
}

// drainSegments returns the device-bound segments queued so far.
func drainSegments(r *Resolver) []ipPacket {
	var out []ipPacket
	time.Sleep(20 * time.Millisecond)
	for p := r.TryNext(); p != nil; p = r.TryNext() {
		var ip ipPacket
		if parseIP(p, &ip) {
			out = append(out, ip)
		}
	}
	return out
}

// TestAdoptReviewFindings (second review): one 204 even when the device pipelines a second request; the closed
// flow's closing segments and the server's late packets are still taken and dropped; timestamps are echoed; TLS is
// never adopted.
func TestAdoptReviewFindings(t *testing.T) {
	r := newTest(t, &fakeUpstream{}, nil)
	req := "GET /a HTTP/1.1\r\nHost: c\r\n\r\n"
	if _, ok := r.Adopt(adoptedSeg(1000, 9000, tcpACK|tcpPSH, "\x16\x03\x01\x02\x00", true)); ok {
		t.Fatal("a TLS record was adopted")
	}
	if _, ok := r.Adopt(adoptedSeg(1000, 9000, tcpACK|tcpPSH, req, true)); !ok {
		t.Fatal("not adopted")
	}
	next := uint32(1000 + len(req))
	if !r.TakeFlow(adoptedSeg(next, 9000, tcpACK|tcpPSH, req, true)) { // pipelined second request
		t.Fatal("pipelined request not taken")
	}
	var data []byte
	for _, s := range drainSegments(r) {
		data = append(data, s.payload...)
		if off := int(s.transport[12]>>4) * 4; off != tcpHeaderLen+12 || s.transport[tcpHeaderLen+2] != 8 {
			t.Fatal("a segment without the flow's timestamps")
		}
		if binary.BigEndian.Uint32(s.transport[tcpHeaderLen+8:]) != 0x1000 {
			t.Fatal("TSecr does not echo the device's TSval")
		}
	}
	if n := bytes.Count(data, []byte("204 No Content")); n != 1 || len(data) != len(response204) {
		t.Fatalf("%d responses, %d bytes", n, len(data))
	}
	// The device acknowledges our FIN (sent after the 204): the connection closes into a tomb.
	end := 9000 + uint32(len(response204)) + 1
	r.TakeFlow(adoptedSeg(next+uint32(len(req)), end, tcpACK, "", true))
	r.tcp.mu.Lock()
	_, open := r.tcp.conns[tcpKey{device: netip.AddrPortFrom(dev4, 41000), served: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 80)}]
	r.tcp.mu.Unlock()
	if open {
		t.Fatal("still open after the FIN was acknowledged")
	}
	// The device's own FIN afterwards is taken and acknowledged; the server's reset is dropped.
	if !r.TakeFlow(adoptedSeg(next+uint32(len(req)), end, tcpACK|tcpFIN, "", true)) {
		t.Fatal("the device's FIN after close would enter the tunnel")
	}
	server := func() []byte {
		from, to := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 80), netip.AddrPortFrom(dev4, 41000)
		b := appendIPHeader(nil, from.Addr(), to.Addr(), protoTCP, tcpHeaderLen)
		b = binary.BigEndian.AppendUint16(b, 80)
		b = binary.BigEndian.AppendUint16(b, 41000)
		return append(b, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, tcpRST, 0, 0, 0, 0, 0, 0)
	}()
	if !r.OwnsReply(server) {
		t.Fatal("the server's late reset would reach the device")
	}
	if segs := drainSegments(r); len(segs) != 1 || segs[0].transport[13] != tcpACK || int(segs[0].transport[12]>>4)*4 != tcpHeaderLen+12 {
		t.Fatalf("the FIN after close was not acknowledged: %d segments", len(segs))
	}
	time.Sleep(tombLinger + 200*time.Millisecond)
	if r.OwnsReply(server) || r.adoptedFlows.Load() != 0 {
		t.Fatal("the tomb never ends")
	}
}
