package resolver

// Regression test from the adversarial review (finding 3): a FIN queued behind window-limited data must not end the
// connection before the data is sent and acknowledged.

import (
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
