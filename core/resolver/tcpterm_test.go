package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// tcpDevice plays the device's side of a DNS-over-TCP connection with raw segments.
type tcpDevice struct {
	t        testing.TB
	r        *Resolver
	from, to netip.AddrPort
	seq, ack uint32
	got      []byte // stream bytes received
	fin, rst bool
}

func (d *tcpDevice) send(flags byte, data []byte, options ...byte) {
	hlen := tcpHeaderLen + len(options)
	length := hlen + len(data)
	b := appendIPHeader(nil, d.from.Addr(), d.to.Addr(), protoTCP, length)
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, d.from.Port())
	b = binary.BigEndian.AppendUint16(b, d.to.Port())
	b = binary.BigEndian.AppendUint32(b, d.seq)
	b = binary.BigEndian.AppendUint32(b, d.ack)
	b = append(b, byte(hlen/4)<<4, flags, 0xff, 0xff, 0, 0, 0, 0)
	b = append(b, options...)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[start+16:], fold(checksum(pseudoSum(d.from.Addr(), d.to.Addr(), protoTCP, length), b[start:])))
	if !d.r.Intercept(b) {
		d.t.Fatal("segment not taken")
	}
	d.seq += uint32(len(data))
	if flags&(tcpSYN|tcpFIN) != 0 {
		d.seq++
	}
}

// receive reads segments for up to wait, acknowledging data, and returns the flags seen.
func (d *tcpDevice) receive(wait time.Duration, until func() bool) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for !until() {
		packet, err := d.r.Next(ctx)
		if err != nil {
			return
		}
		if !validChecksum(packet) {
			d.t.Fatal("segment with a bad checksum")
		}
		var p ipPacket
		if !parseIP(packet, &p) || p.proto != protoTCP {
			d.t.Fatal("not a TCP segment")
		}
		tcp := p.transport
		flags := tcp[13]
		seq := binary.BigEndian.Uint32(tcp[4:])
		switch {
		case flags&tcpRST != 0:
			d.rst = true
		case flags&tcpSYN != 0:
			d.ack = seq + 1
		default:
			if seq == d.ack {
				d.got = append(d.got, p.payload...)
				d.ack += uint32(len(p.payload))
				if flags&tcpFIN != 0 {
					d.ack++
					d.fin = true
				}
			}
			if len(p.payload) > 0 || flags&tcpFIN != 0 {
				d.send(tcpACK, nil)
			}
		}
	}
}

func (d *tcpDevice) connect() {
	d.seq = 1000
	d.send(tcpSYN, nil, 2, 4, 0x05, 0xb4) // MSS 1460
	d.receive(time.Second, func() bool { return d.ack != 0 || d.rst })
	if d.rst || d.ack == 0 {
		d.t.Fatal("no SYN-ACK")
	}
	d.send(tcpACK, nil)
}

func framed(msgs ...[]byte) []byte {
	var b []byte
	for _, m := range msgs {
		b = binary.BigEndian.AppendUint16(b, uint16(len(m)))
		b = append(b, m...)
	}
	return b
}

// messages splits the received stream into DNS messages.
func (d *tcpDevice) messages() []dnsmessage.Message {
	var out []dnsmessage.Message
	b := d.got
	for len(b) >= 2 && len(b) >= 2+int(be16(b)) {
		n := int(be16(b))
		out = append(out, parseMsg(d.t, b[2:2+n]))
		b = b[2+n:]
	}
	return out
}

func TestTCPPipelined(t *testing.T) {
	up := &fakeUpstream{answer: func(q []byte) ([]byte, error) { return buildAnswer(q, answerSpec{records: 1, txtSize: 3000}) }}
	f := &testFilter{block: map[string]bool{"tracker.example": true}}
	r := newTest(t, up, func(c *Config) { c.Filter = f })
	for _, to := range []netip.Addr{r4, r6} {
		from := netip.AddrPortFrom(dev4, 40000)
		if to.Is6() {
			from = netip.AddrPortFrom(dev6, 40000)
		}
		d := &tcpDevice{t: t, r: r, from: from, to: netip.AddrPortFrom(to, 53)}
		d.connect()
		q1 := clientQuery{id: 1, name: "big.example.", qtype: dnsmessage.TypeTXT}.build(t)
		q2 := clientQuery{id: 2, name: "tracker.example.", qtype: dnsmessage.TypeA}.build(t)
		stream := framed(q1, q2)
		// The two queries in two segments, the second carrying the end of the first and all of the next.
		d.send(tcpACK|tcpPSH, stream[:10])
		d.send(tcpACK|tcpPSH, stream[10:])
		d.receive(wait, func() bool { return len(d.messages()) == 2 })
		msgs := d.messages()
		if len(msgs) != 2 {
			t.Fatalf("%s: %d answers", to, len(msgs))
		}
		ids := map[uint16]dnsmessage.Message{}
		for _, m := range msgs {
			ids[m.Header.ID] = m
		}
		// Over TCP the 3000-byte answer is not truncated.
		if a := ids[1]; a.Header.Truncated || len(a.Answers) != 1 {
			t.Errorf("%s: TCP answer %+v", to, a.Header)
		}
		if a := ids[2]; len(a.Answers) != 0 || len(a.Authorities) != 1 {
			t.Errorf("%s: blocked answer over TCP %+v", to, a)
		}
		// The device closes; the terminator answers with its FIN.
		d.send(tcpFIN|tcpACK, nil)
		d.receive(wait, func() bool { return d.fin })
		if !d.fin {
			t.Fatalf("%s: no FIN", to)
		}
	}
	time.Sleep(20 * time.Millisecond)
	r.tcp.mu.Lock()
	open := len(r.tcp.conns)
	r.tcp.mu.Unlock()
	if open != 0 {
		t.Errorf("%d connections left after close", open)
	}
}

func TestTCPRefusesAndResets(t *testing.T) {
	r := newTest(t, &fakeUpstream{}, nil)
	// A segment for no connection gets a reset.
	d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 40001), to: netip.AddrPortFrom(r4, 53), ack: 5}
	d.send(tcpACK, []byte{0, 1, 2})
	d.receive(time.Second, func() bool { return d.rst })
	if !d.rst {
		t.Error("no reset for a stray segment")
	}
	// The seventeenth connection is refused.
	for i := range maxTCPConns {
		c := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, uint16(41000+i)), to: netip.AddrPortFrom(r4, 53)}
		c.connect()
	}
	extra := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 42000), to: netip.AddrPortFrom(r4, 53)}
	extra.seq = 1
	extra.send(tcpSYN, nil)
	extra.receive(time.Second, func() bool { return extra.rst })
	if !extra.rst || r.Stats().TCPRefused != 1 {
		t.Errorf("connection over the limit: rst %v, stats %+v", extra.rst, r.Stats())
	}
	// Broken framing (a length no DNS message can have) resets the connection.
	bad := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 41000), to: netip.AddrPortFrom(r4, 53)}
	r.tcp.close()
	bad.connect()
	bad.send(tcpACK, []byte{0, 3, 1, 2, 3})
	bad.receive(time.Second, func() bool { return bad.rst })
	if !bad.rst {
		t.Error("broken framing was not reset")
	}
	// A junk message of the largest length gets no answer, and the connection still closes cleanly.
	junk := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 41001), to: netip.AddrPortFrom(r4, 53)}
	junk.connect()
	stream := append([]byte{0xff, 0xff}, bytes.Repeat([]byte{0xff}, 65535)...)
	for len(stream) > 0 {
		n := min(len(stream), 30000)
		junk.send(tcpACK, stream[:n])
		stream = stream[n:]
	}
	junk.send(tcpFIN|tcpACK, nil)
	junk.receive(time.Second, func() bool { return junk.fin || junk.rst })
	if !junk.fin || len(junk.got) != 0 {
		t.Errorf("junk query: fin %v rst %v, %d bytes", junk.fin, junk.rst, len(junk.got))
	}
}

// TestTCPRetransmits: an answer segment lost on the way to the device is sent again.
func TestTCPRetransmits(t *testing.T) {
	r := newTest(t, &fakeUpstream{}, nil)
	d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 40002), to: netip.AddrPortFrom(r4, 53)}
	d.connect()
	d.send(tcpACK|tcpPSH, framed(clientQuery{id: 7, name: "example.com.", qtype: dnsmessage.TypeA}.build(t)))
	// Lose the first data segment.
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for {
		p, err := r.Next(ctx)
		if err != nil {
			t.Fatal("no answer segment")
		}
		var ip ipPacket
		parseIP(p, &ip)
		if len(ip.payload) > 0 {
			break
		}
	}
	d.receive(3*time.Second, func() bool { return len(d.messages()) == 1 })
	if len(d.messages()) != 1 {
		t.Fatal("the lost answer was not sent again")
	}
}

// FuzzTCPTerminator: any sequence of segments to the resolver's port 53 leaves no fault, at most the connection
// limit, and a Close that returns.
func FuzzTCPTerminator(f *testing.F) {
	f.Add([]byte{0x02, 0, 0, 0, 0, 0x10, 0, 2, 0, 0x18, 0, 30})
	f.Add([]byte{0x02, 1, 0x11, 1, 0x04, 1})
	f.Fuzz(func(t *testing.T, script []byte) {
		r, err := New(Config{Addresses: []netip.Addr{r4}, Upstream: &fakeUpstream{}, Encrypted: true})
		if err != nil {
			t.Fatal(err)
		}
		q := framed(clientQuery{id: 1, name: "example.com.", qtype: dnsmessage.TypeA}.build(t))
		// Each step: flags, a port selector, then how much of the query stream to send from where.
		for i := 0; i+2 < len(script); i += 3 {
			flags, port, cut := script[i], script[i+1], int(script[i+2])
			d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 40000+uint16(port%24)), to: netip.AddrPortFrom(r4, 53)}
			d.seq, d.ack = uint32(cut)*7, uint32(port)*13
			off := min(cut%len(q), len(q))
			d.send(flags&0x3f, q[off:min(len(q), off+cut%17)])
			for r.TryNext() != nil {
			}
		}
		r.tcp.mu.Lock()
		open := len(r.tcp.conns)
		r.tcp.mu.Unlock()
		if open > maxTCPConns || r.Faulted() {
			t.Fatalf("%d connections, fault %v", open, r.Faulted())
		}
		done := make(chan struct{})
		go func() { r.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Close hung")
		}
	})
}

// TestTerminatorPanics (the lead's review): a panic under the terminator's lock, on a segment or in a timer, faults
// the resolver and releases the lock, so Close still returns.
func TestTerminatorPanics(t *testing.T) {
	for _, where := range []string{"segment", "timer"} {
		r := newTest(t, &fakeUpstream{}, nil)
		d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, 40900), to: netip.AddrPortFrom(r4, 53)}
		boom := func() { panic("injected") }
		if where == "segment" {
			terminatorTestHook.Store(&boom)
			d.seq = 1
			d.send(tcpSYN, nil)
		} else {
			d.connect()
			terminatorTestHook.Store(&boom)
			r.tcp.mu.Lock()
			for _, c := range r.tcp.conns {
				c.timer.Reset(time.Millisecond)
			}
			r.tcp.mu.Unlock()
			time.Sleep(50 * time.Millisecond)
		}
		terminatorTestHook.Store(nil)
		if !r.Faulted() {
			t.Fatalf("%s: no fault", where)
		}
		done := make(chan struct{})
		go func() { r.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: Close hung: the lock was kept", where)
		}
	}
}
