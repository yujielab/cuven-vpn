package resolver

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// The device-facing TCP terminator (DESIGN13 §3.4): DNS over TCP to the resolver's addresses, RFC 7766 framing,
// pipelined queries answered in any order. The link is the device's own packet flow: no loss in the network sense,
// but a full queue can drop a segment, so unacknowledged data is resent from the first unacknowledged byte.
//
// It is deliberately small: no window scaling, SACK or timestamps are offered (the SYN-ACK carries only MSS), the
// receive side takes only in-order segments, and a connection that misbehaves is reset.

const (
	maxTCPConns     = 16
	tcpWindow       = 65535
	tcpMaxBuffered  = 72 << 10  // receive plus send bytes held per connection: one largest answer and its framing
	tcpAllBuffered  = 256 << 10 // the same over every connection
	tcpIdle         = 10 * time.Second
	tcpRetransmit   = 400 * time.Millisecond
	tcpMaxRetries   = 6
	defaultTCPMSS   = 536
	tcpHeaderLen    = 20
	tcpFIN          = 0x01
	tcpSYN          = 0x02
	tcpRST          = 0x04
	tcpPSH          = 0x08
	tcpACK          = 0x10
	maxAnswerOnWire = 65535
)

type tcpKey struct {
	device, served netip.AddrPort
}

type tcpState uint8

const (
	stateSynReceived tcpState = iota
	stateEstablished
	stateCloseWait // the device sent FIN; answers may still go out, then our FIN
	stateFinSent   // our FIN is out
)

type tcpConn struct {
	key   tcpKey
	state tcpState
	// Receive side: the next byte expected; buffered bytes not yet framed.
	rcvNxt uint32
	rbuf   []byte
	// Send side: sndUna is the first unacknowledged byte, at sbuf[0]; sndNxt the next to send. iss is our initial
	// sequence number. finQueued: our FIN follows the data in sbuf.
	iss, sndUna, sndNxt uint32
	// sndMax is the highest sequence number sent so far.
	sndMax             uint32
	sbuf               []byte
	peerWindow         uint32
	mss                int
	finQueued, finSent bool
	pending            int // queries sent to the resolver and not yet answered
	retries            int
	timer              *time.Timer
	lastActive         time.Time
	closed             bool
	// discard, for a connection adopted by C10, reads and forgets an HTTP/1 request; nil for DNS over TCP.
	discard *httpDiscard
	// The adopted flow's timestamps: tsRecent is the device's latest TSval, tsServer the server's clock (the
	// device's latest TSecr) at tsAt.
	tsOK               bool
	tsRecent, tsServer uint32
	tsAt               time.Time
}

type terminator struct {
	r     *Resolver
	mu    sync.Mutex
	conns map[tcpKey]*tcpConn
	// adopted counts C10's connections, held apart from the DNS connections' limit.
	adopted int
	// tombs are C10's closed connections for tombLinger: the device's closing segments are still taken (and
	// acknowledged) and the server's late packets still dropped, never crossing the tunnel or reaching the device.
	tombs map[tcpKey]tomb
}

type tomb struct {
	seq, ack uint32 // our next sequence number and the device's, at the close
	// The flow's timestamps, so the tomb's acknowledgments carry them like every other segment of the flow.
	tsOK               bool
	tsRecent, tsServer uint32
	tsAt               time.Time
}

// maxTombs bounds the tombs; Adopt refuses while they are full.
const maxTombs = 64

const tombLinger = 3 * time.Second

// buffered returns the bytes every connection holds; the caller holds mu. At most 16 + 16 connections.
func (t *terminator) buffered() int {
	n := 0
	for _, c := range t.conns {
		n += len(c.rbuf) + len(c.sbuf)
	}
	return n
}

// bury keeps a closed adopted connection's key for tombLinger; the caller holds mu. The resolver's adopted count
// (the fast path of TakeFlow and OwnsReply) drops when the tomb goes.
func (t *terminator) bury(c *tcpConn) {
	if t.tombs == nil {
		t.tombs = make(map[tcpKey]tomb)
	}
	t.tombs[c.key] = tomb{seq: c.sndMax, ack: c.rcvNxt, tsOK: c.tsOK, tsRecent: c.tsRecent, tsServer: c.tsServer, tsAt: c.tsAt}
	key := c.key
	time.AfterFunc(tombLinger, func() {
		t.mu.Lock()
		if _, ok := t.tombs[key]; ok {
			delete(t.tombs, key)
			t.r.adoptedFlows.Add(-1)
		}
		t.mu.Unlock()
	})
}

// noteTimestamps records an adopted flow's TCP timestamps from a device segment.
func (c *tcpConn) noteTimestamps(tcp []byte) {
	off := int(tcp[12]>>4) * 4
	for opts := tcp[tcpHeaderLen:min(off, len(tcp))]; len(opts) > 0; {
		switch opts[0] {
		case 0:
			return
		case 1:
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || int(opts[1]) < 2 || int(opts[1]) > len(opts) {
			return
		}
		if opts[0] == 8 && opts[1] == 10 {
			c.tsOK = true
			c.tsRecent = binary.BigEndian.Uint32(opts[2:])
			c.tsServer = binary.BigEndian.Uint32(opts[6:])
			c.tsAt = time.Now()
		}
		opts = opts[opts[1]:]
	}
}

func newTerminator(r *Resolver) *terminator {
	return &terminator{r: r, conns: make(map[tcpKey]*tcpConn)}
}

// seqLT compares sequence numbers modulo 2^32.
func seqLT(a, b uint32) bool  { return int32(a-b) < 0 }
func seqLEQ(a, b uint32) bool { return int32(a-b) <= 0 }

// segment handles one TCP segment from the device. Complete queries go to the resolver after the lock is released:
// a local answer comes back synchronously and takes the lock itself.
func (t *terminator) segment(p *ipPacket) {
	for _, q := range t.lockedSegment(p) {
		if !t.r.resolve(q.msg, maxAnswerOnWire, q.reply) {
			q.reply.abandon()
		}
		clear(q.msg)
	}
}

// lockedSegment runs segmentLocked under the lock, released even when it panics (the panic then becomes the
// resolver's fault in Take, and Close can still take the lock).
func (t *terminator) lockedSegment(p *ipPacket) []tcpQuery {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.segmentLocked(p)
}

type tcpQuery struct {
	msg   []byte
	reply *tcpReply
}

// terminatorTestHook, set only by tests, runs at the start of segmentLocked and fire, under the lock.
var terminatorTestHook atomic.Pointer[func()]

func (t *terminator) segmentLocked(p *ipPacket) (queries []tcpQuery) {
	if hook := terminatorTestHook.Load(); hook != nil {
		(*hook)()
	}
	tcp := p.transport
	seq := binary.BigEndian.Uint32(tcp[4:])
	ack := binary.BigEndian.Uint32(tcp[8:])
	flags := tcp[13]
	window := uint32(binary.BigEndian.Uint16(tcp[14:]))
	key := tcpKey{device: netip.AddrPortFrom(p.src, p.srcPort), served: netip.AddrPortFrom(p.dst, p.dstPort)}
	c := t.conns[key]
	if flags&tcpRST != 0 {
		if c != nil {
			t.remove(c)
		}
		return
	}
	if c == nil {
		if flags&tcpSYN == 0 || flags&tcpACK != 0 {
			if flags&tcpACK != 0 {
				t.emit(key, ack, 0, tcpRST, nil)
			} else {
				t.emit(key, 0, seq+uint32(len(p.payload))+uint32(flags&tcpFIN), tcpRST|tcpACK, nil)
			}
			return
		}
		if len(t.conns)-t.adopted >= maxTCPConns {
			t.r.stats.tcpRefused.Add(1)
			t.emit(key, 0, seq+1, tcpRST|tcpACK, nil)
			return
		}
		c = &tcpConn{key: key, rcvNxt: seq + 1, iss: rand.Uint32(), peerWindow: window, mss: synMSS(tcp, p.src.Is4()), lastActive: time.Now()}
		c.sndUna, c.sndNxt, c.sndMax = c.iss, c.iss+1, c.iss+1
		t.conns[key] = c
		t.r.stats.tcpConns.Add(1)
		t.sendSynAck(c)
		t.arm(c)
		return
	}
	c.lastActive = time.Now()
	if c.discard != nil {
		c.noteTimestamps(tcp)
	}
	if flags&tcpSYN != 0 {
		if c.state == stateSynReceived && seq+1 == c.rcvNxt {
			t.sendSynAck(c) // our SYN-ACK was lost
			return
		}
		t.reset(c)
		return
	}
	if flags&tcpACK == 0 {
		return
	}
	// Acknowledgment: anything up to the highest byte ever sent (sndMax, which a go-back retransmission does not
	// lower) is valid.
	if seqLT(c.sndMax, ack) {
		t.emitAck(c) // acknowledges what we never sent
		return
	}
	if c.state == stateSynReceived {
		if ack != c.iss+1 {
			t.reset(c)
			return
		}
		c.state = stateEstablished
		c.sndUna = ack
	}
	if seqLT(c.sndUna, ack) {
		acked := int(ack - c.sndUna)
		data := min(acked, len(c.sbuf))
		clear(c.sbuf[:data])
		c.sbuf = c.sbuf[data:]
		c.sndUna = ack
		if seqLT(c.sndNxt, ack) {
			c.sndNxt = ack // a late ACK for data sent before a go-back retransmission
		}
		c.retries = 0
	}
	c.peerWindow = window
	// Data and FIN, in order only.
	if len(p.payload) > 0 || flags&tcpFIN != 0 {
		if seq != c.rcvNxt {
			t.emitAck(c)
			return
		}
		if len(p.payload) > 0 && c.discard != nil {
			// C10: an adopted upload. Its bytes are acknowledged and forgotten; once the request is complete the
			// device gets 204 and our FIN.
			c.rcvNxt += uint32(len(p.payload))
			switch c.discard.feed(p.payload) {
			case discardBad:
				t.reset(c)
				return
			case discardDone:
				// The request is complete: one 204, then our FIN. Bytes after it (a pipelined request) are
				// acknowledged and ignored; feed reports done only once.
				if c.state == stateEstablished {
					c.sbuf = append(c.sbuf, response204...)
					c.state = stateCloseWait
				}
			}
		} else if len(p.payload) > 0 {
			if c.state != stateEstablished || len(c.rbuf)+len(c.sbuf)+len(p.payload) > tcpMaxBuffered ||
				t.buffered()+len(p.payload) > tcpAllBuffered {
				t.reset(c)
				return
			}
			c.rbuf = append(c.rbuf, p.payload...)
			c.rcvNxt += uint32(len(p.payload))
			queries = t.frame(c)
			if c.closed {
				return queries // framing broken: frame reset the connection
			}
		}
		if flags&tcpFIN != 0 {
			c.rcvNxt++
			if c.state == stateEstablished {
				c.state = stateCloseWait
			}
		}
		t.emitAck(c)
	}
	if c.state == stateFinSent && c.finSent && c.sndUna == c.sndMax {
		t.remove(c) // our FIN is acknowledged
		return
	}
	t.flush(c)
	return queries
}

// synMSS reads the MSS option of a SYN, bounded by the defaults of RFC 879 and RFC 8200.
func synMSS(tcp []byte, v4 bool) int {
	mss := defaultTCPMSS
	if !v4 {
		mss = 1220
	}
	off := int(tcp[12]>>4) * 4
	opts := tcp[tcpHeaderLen:off]
	for len(opts) > 0 {
		switch opts[0] {
		case 0:
			return mss
		case 1:
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || int(opts[1]) < 2 || int(opts[1]) > len(opts) {
			return mss
		}
		if opts[0] == 2 && opts[1] == 4 {
			if v := int(binary.BigEndian.Uint16(opts[2:])); v >= 64 {
				mss = min(v, 1460)
			}
		}
		opts = opts[opts[1]:]
	}
	return mss
}

// frame takes complete length-prefixed messages out of the receive buffer, as copies for the resolver.
func (t *terminator) frame(c *tcpConn) []tcpQuery {
	var queries []tcpQuery
	for len(c.rbuf) >= 2 {
		n := int(binary.BigEndian.Uint16(c.rbuf))
		if n < dnsHeaderLen {
			t.reset(c) // no DNS message is this short (RFC 7766 framing broken)
			return queries
		}
		if len(c.rbuf) < 2+n {
			break
		}
		c.pending++
		t.r.stats.tcpQueries.Add(1)
		queries = append(queries, tcpQuery{msg: append([]byte(nil), c.rbuf[2:2+n]...), reply: &tcpReply{t: t, key: c.key}})
		clear(c.rbuf[:2+n])
		c.rbuf = c.rbuf[2+n:]
	}
	if len(c.rbuf) == 0 {
		c.rbuf = nil
	}
	return queries
}

type tcpReply struct {
	t    *terminator
	key  tcpKey
	once sync.Once
}

// abandon gives up a query that will get no answer, so the connection does not wait for it before closing.
func (rp *tcpReply) abandon() {
	rp.once.Do(func() {
		t := rp.t
		t.mu.Lock()
		defer t.mu.Unlock()
		if c := t.conns[rp.key]; c != nil && !c.closed {
			c.pending--
			t.flush(c)
		}
	})
}

// reply frames an answer and sends it on its connection, if the connection still exists.
func (rp *tcpReply) reply(_ *Resolver, answer []byte) {
	rp.once.Do(func() {
		t := rp.t
		t.mu.Lock()
		defer t.mu.Unlock()
		c := t.conns[rp.key]
		if c == nil || c.closed {
			return
		}
		c.pending--
		if len(c.sbuf)+len(c.rbuf)+2+len(answer) > tcpMaxBuffered || t.buffered()+2+len(answer) > tcpAllBuffered {
			t.reset(c)
			return
		}
		c.sbuf = binary.BigEndian.AppendUint16(c.sbuf, uint16(len(answer)))
		c.sbuf = append(c.sbuf, answer...)
		c.lastActive = time.Now()
		t.flush(c)
	})
}

// flush sends what the peer's window allows, then our FIN once the device has closed and every answer is out.
func (t *terminator) flush(c *tcpConn) {
	if c.state == stateSynReceived {
		return
	}
	if c.state == stateCloseWait && c.pending == 0 && !c.finQueued {
		c.finQueued = true
		c.state = stateFinSent
	}
	sent := int(c.sndNxt - c.sndUna)
	limit := min(len(c.sbuf), int(c.peerWindow))
	for sent < limit {
		n := min(limit-sent, c.mss)
		t.emitC(c, c.sndNxt, c.rcvNxt, tcpACK|tcpPSH, c.sbuf[sent:sent+n])
		c.sndNxt += uint32(n)
		sent += n
	}
	defer func() {
		if seqLT(c.sndMax, c.sndNxt) {
			c.sndMax = c.sndNxt
		}
	}()
	if c.finQueued && !c.finSent && sent == len(c.sbuf) {
		t.emitC(c, c.sndNxt, c.rcvNxt, tcpFIN|tcpACK, nil)
		c.sndNxt++
		c.finSent = true
	}
	if c.sndNxt != c.sndUna {
		t.arm(c)
	}
}

// arm starts the connection's timer: retransmission while data is unacknowledged, else the idle check.
func (t *terminator) arm(c *tcpConn) {
	if c.timer != nil {
		c.timer.Stop()
	}
	delay := tcpIdle
	if c.sndNxt != c.sndUna || c.state == stateSynReceived {
		delay = tcpRetransmit << min(c.retries, 4)
	}
	c.timer = time.AfterFunc(delay, func() { t.fire(c) })
}

func (t *terminator) fire(c *tcpConn) {
	defer t.r.recoverFault() // a timer goroutine: a panic is the resolver's fault, never the extension's crash
	t.mu.Lock()
	defer t.mu.Unlock()
	if hook := terminatorTestHook.Load(); hook != nil {
		(*hook)()
	}
	if c.closed {
		return
	}
	if c.sndNxt != c.sndUna || c.state == stateSynReceived {
		c.retries++
		if c.retries > tcpMaxRetries {
			t.reset(c)
			return
		}
		if c.state == stateSynReceived {
			t.sendSynAck(c)
		} else {
			// Go back to the first unacknowledged byte.
			c.sndNxt = c.sndUna
			c.finSent = false
			t.flush(c)
		}
		t.arm(c)
		return
	}
	if time.Since(c.lastActive) >= 3*tcpIdle {
		t.reset(c) // stalled in any state (a zero window that never opens): give the slot back
		return
	}
	if time.Since(c.lastActive) >= tcpIdle && c.pending == 0 && c.state == stateEstablished {
		// RFC 7766 §6.2.3: the server closes an idle connection.
		c.state = stateCloseWait
		t.flush(c)
		return
	}
	t.arm(c)
}

func (t *terminator) sendSynAck(c *tcpConn) {
	t.emitC(c, c.iss, c.rcvNxt, tcpSYN|tcpACK, nil)
}

func (t *terminator) emitAck(c *tcpConn) {
	t.emitC(c, c.sndNxt, c.rcvNxt, tcpACK, nil)
}

// reset sends RST and forgets the connection.
func (t *terminator) reset(c *tcpConn) {
	t.emitC(c, c.sndNxt, c.rcvNxt, tcpRST|tcpACK, nil)
	t.remove(c)
}

func (t *terminator) remove(c *tcpConn) {
	if c.discard != nil && !c.closed {
		t.adopted--
		c.discard.wipe()
		t.bury(c)
	}
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
	}
	clear(c.rbuf)
	clear(c.sbuf)
	c.rbuf, c.sbuf = nil, nil
	delete(t.conns, c.key)
}

// emit sends one segment from the served address to the device. A SYN-ACK carries the MSS option.
// emitC emits for a connection: an adopted one (C10) carries the TCP timestamps its flow negotiated with the server
// (RFC 7323 §3.2: a segment without them may be dropped), echoing the device's latest TSval and running on the
// server's clock as the device last saw it.
func (t *terminator) emitC(c *tcpConn, seq, ack uint32, flags byte, data []byte) {
	var ts []byte
	if c.tsOK {
		var opt [12]byte
		opt[0], opt[1], opt[2], opt[3] = 1, 1, 8, 10
		binary.BigEndian.PutUint32(opt[4:], c.tsServer+uint32(time.Since(c.tsAt).Milliseconds()))
		binary.BigEndian.PutUint32(opt[8:], c.tsRecent)
		ts = opt[:]
	}
	t.emitOpts(c.key, seq, ack, flags, ts, data)
}

func (t *terminator) emit(key tcpKey, seq, ack uint32, flags byte, data []byte) {
	t.emitOpts(key, seq, ack, flags, nil, data)
}

func (t *terminator) emitOpts(key tcpKey, seq, ack uint32, flags byte, opts, data []byte) {
	hlen := tcpHeaderLen + len(opts)
	if flags&tcpSYN != 0 {
		hlen += 4
	}
	length := hlen + len(data)
	src, dst := key.served, key.device
	b := appendIPHeader(make([]byte, 0, 40+length), src.Addr(), dst.Addr(), protoTCP, length)
	start := len(b)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	b = binary.BigEndian.AppendUint32(b, seq)
	b = binary.BigEndian.AppendUint32(b, ack)
	b = append(b, byte(hlen/4)<<4, flags)
	b = binary.BigEndian.AppendUint16(b, tcpWindow)
	b = append(b, 0, 0, 0, 0)
	if flags&tcpSYN != 0 {
		mss := 1460
		if src.Addr().Is6() {
			mss = 1440
		}
		b = append(b, 2, 4, byte(mss>>8), byte(mss))
	}
	b = append(b, opts...)
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[start+16:], fold(checksum(pseudoSum(src.Addr(), dst.Addr(), protoTCP, length), b[start:])))
	t.r.enqueue(b)
}

// close drops every connection without a word: the session is over.
func (t *terminator) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.conns {
		t.remove(c)
	}
}
