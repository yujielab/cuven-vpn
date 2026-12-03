package resolver

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"time"
)

// C10 接收即丢弃 (DESIGN13 §3.10, 实验性 per entry; 标准 and 智能模式, never 高安全模式): for a plaintext HTTP/1 upload
// to a collector the Lab verified deletes its queued events on any 2xx, the core takes the device's side of the TCP
// connection over (Adopt), acknowledges every byte of the request up to its Content-Length or the chunked end,
// forgets them, answers "204 No Content" with "Connection: close" and FIN, and resets the server's side. The SDK
// then drops its queue instead of uploading the events later from the real address. TLS and QUIC are only ever
// reset; a TLS response is never forged. Headers are parsed in a buffer zeroed after; nothing is stored.
//
// The shield decides which flow to adopt (its gate reads the Host, tracker-core flags the entry); this file only does
// what follows, on the terminator shared with DNS over TCP.

const (
	maxDiscardHead  = 8 << 10
	maxDiscardBody  = 16 << 20
	maxAdopted      = 16
	discardChunkMax = 64
)

var response204 = []byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

type discardResult uint8

const (
	discardMore discardResult = iota
	discardDone
	discardBad
)

type discardState uint8

const (
	inHead discardState = iota
	inLength
	inChunkSize
	inChunkData
	inChunkDataEnd
	inTrailer
	inDone
)

// httpDiscard reads one HTTP/1 request and keeps nothing of it but its position.
type httpDiscard struct {
	state     discardState
	reported  bool   // discardDone was returned: later bytes are ignored
	head      []byte // the request head until its end; zeroed when parsed
	remaining int64  // body bytes left (Content-Length) or chunk bytes left
	line      []byte // a chunk-size or trailer line being read
	total     int64
}

func (d *httpDiscard) wipe() {
	clear(d.head)
	clear(d.line)
	d.head, d.line = nil, nil
}

// feed takes the next request bytes.
func (d *httpDiscard) feed(b []byte) discardResult {
	if d.state == inDone {
		return discardMore // after the request: acknowledged, ignored
	}
	d.total += int64(len(b))
	if d.total > maxDiscardBody+maxDiscardHead {
		return discardBad
	}
	for len(b) > 0 && d.state != inDone {
		switch d.state {
		case inHead:
			d.head = append(d.head, b...)
			b = nil
			end := bytes.Index(d.head, []byte("\r\n\r\n"))
			if end < 0 {
				if len(d.head) > maxDiscardHead {
					return discardBad
				}
				continue
			}
			rest := d.head[end+4:]
			length, chunked, ok := requestBody(d.head[:end])
			if !ok {
				return discardBad
			}
			b = append([]byte(nil), rest...) // the body bytes that came with the head
			clear(d.head)
			d.head = nil
			switch {
			case chunked:
				d.state = inChunkSize
			case length > 0:
				d.state, d.remaining = inLength, length
			default:
				d.state = inDone
			}
			defer clear(b)
		case inLength:
			n := min(int64(len(b)), d.remaining)
			d.remaining -= n
			b = b[n:]
			if d.remaining == 0 {
				d.state = inDone
			}
		case inChunkSize, inTrailer:
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				d.line = append(d.line, b...)
				b = nil
			} else {
				d.line = append(d.line, b[:i]...)
				b = b[i+1:]
			}
			if len(d.line) > discardChunkMax {
				return discardBad
			}
			if i < 0 {
				continue
			}
			line := bytes.TrimRight(d.line, "\r")
			if d.state == inTrailer {
				if len(line) == 0 {
					d.state = inDone
				}
			} else {
				size, ok := chunkSize(line)
				if !ok {
					return discardBad
				}
				if size == 0 {
					d.state = inTrailer
				} else {
					d.state, d.remaining = inChunkData, size
				}
			}
			clear(d.line)
			d.line = d.line[:0]
		case inChunkData:
			n := min(int64(len(b)), d.remaining)
			d.remaining -= n
			b = b[n:]
			if d.remaining == 0 {
				d.state, d.remaining = inChunkDataEnd, 2
			}
		case inChunkDataEnd:
			n := min(int64(len(b)), d.remaining)
			d.remaining -= n
			b = b[n:]
			if d.remaining == 0 {
				d.state = inChunkSize
			}
		}
	}
	if d.state == inDone && !d.reported {
		d.reported = true
		return discardDone
	}
	return discardMore
}

// requestBody reads a request head: the body's Content-Length, or chunked transfer coding. A head with neither has
// no body.
func requestBody(head []byte) (length int64, chunked, ok bool) {
	for bytes.HasPrefix(head, []byte("\r\n")) {
		head = head[2:] // RFC 9112 §2.2: empty lines before the request line are ignored
	}
	lines := bytes.Split(head, []byte("\r\n"))
	if len(lines) == 0 || !bytes.Contains(lines[0], []byte(" HTTP/1.")) {
		return 0, false, false
	}
	for _, l := range lines[1:] {
		name, value, found := bytes.Cut(l, []byte(":"))
		if !found {
			return 0, false, false
		}
		value = bytes.TrimSpace(value)
		switch {
		case bytes.EqualFold(bytes.TrimSpace(name), []byte("content-length")):
			n := int64(0)
			if len(value) == 0 || len(value) > 10 {
				return 0, false, false
			}
			for _, c := range value {
				if c < '0' || c > '9' {
					return 0, false, false
				}
				n = n*10 + int64(c-'0')
			}
			if n > maxDiscardBody {
				return 0, false, false
			}
			length = n
		case bytes.EqualFold(bytes.TrimSpace(name), []byte("transfer-encoding")):
			if !bytes.EqualFold(value, []byte("chunked")) {
				return 0, false, false
			}
			chunked = true
		}
	}
	return length, chunked, true
}

func chunkSize(line []byte) (int64, bool) {
	if i := bytes.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 || len(line) > 8 {
		return 0, false
	}
	var n int64
	for _, c := range line {
		switch {
		case '0' <= c && c <= '9':
			n = n*16 + int64(c-'0')
		case 'a' <= c && c <= 'f':
			n = n*16 + int64(c-'a'+10)
		case 'A' <= c && c <= 'F':
			n = n*16 + int64(c-'A'+10)
		default:
			return 0, false
		}
	}
	return n, true
}

// Adopt takes over a device's plaintext HTTP/1 upload at its first request segment (C10): packet is that segment
// (TCP with payload, device → server). It returns the reset to send to the server into the tunnel, and whether the
// flow was adopted; the caller then drops packet. Later device segments of the flow go to TakeFlow, the server's
// packets are dropped (OwnsReply).
func (r *Resolver) Adopt(packet []byte) (serverReset []byte, ok bool) {
	defer r.recoverFault()
	var p ipPacket
	if r.faulted.Load() || r.closed.Load() || !parseIP(packet, &p) || p.proto != protoTCP || len(p.payload) == 0 {
		return nil, false
	}
	tcp := p.transport
	seq := binary.BigEndian.Uint32(tcp[4:])
	ack := binary.BigEndian.Uint32(tcp[8:])
	if tcp[13]&(tcpSYN|tcpRST|tcpFIN) != 0 || tcp[13]&tcpACK == 0 || !looksHTTP1(p.payload) {
		return nil, false
	}
	key := tcpKey{device: netip.AddrPortFrom(p.src, p.srcPort), served: netip.AddrPortFrom(p.dst, p.dstPort)}
	t := r.tcp
	t.mu.Lock()
	_, buried := t.tombs[key]
	if r.closed.Load() || buried || t.conns[key] != nil || t.adopted >= maxAdopted || len(t.tombs) >= maxTombs {
		t.mu.Unlock()
		return nil, false
	}
	mss := defaultTCPMSS
	if p.src.Is6() {
		mss = 1220
	}
	c := &tcpConn{key: key, state: stateEstablished, rcvNxt: seq, iss: ack - 1, sndUna: ack, sndNxt: ack, sndMax: ack,
		peerWindow: uint32(binary.BigEndian.Uint16(tcp[14:])), mss: mss, lastActive: time.Now(), discard: &httpDiscard{}}
	c.noteTimestamps(tcp)
	t.conns[key] = c
	t.adopted++
	r.adoptedFlows.Add(1)
	r.stats.adopted.Add(1)
	t.arm(c)
	t.mu.Unlock()
	r.tcp.segment(&p) // the segment's request bytes
	// The server's side: a reset from the device's address, at the sequence the server expects next.
	reset := appendIPHeader(make([]byte, 0, 60), p.src, p.dst, protoTCP, tcpHeaderLen)
	start := len(reset)
	reset = binary.BigEndian.AppendUint16(reset, p.srcPort)
	reset = binary.BigEndian.AppendUint16(reset, p.dstPort)
	reset = binary.BigEndian.AppendUint32(reset, seq)
	reset = binary.BigEndian.AppendUint32(reset, 0)
	reset = append(reset, byte(tcpHeaderLen/4)<<4, tcpRST, 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(reset[start+16:], fold(checksum(pseudoSum(p.src, p.dst, protoTCP, tcpHeaderLen), reset[start:])))
	return reset, true
}

// looksHTTP1 is the terminator's own check, whatever the shield decided: the first request bytes start with an
// HTTP method token and a space (or the empty lines RFC 9112 allows before it). A TLS record (0x16) or anything
// else is never adopted, so a TLS response is never forged.
func looksHTTP1(b []byte) bool {
	for bytes.HasPrefix(b, []byte("\r\n")) {
		b = b[2:]
	}
	i := 0
	for i < len(b) && i < 8 && 'A' <= b[i] && b[i] <= 'Z' {
		i++
	}
	return i >= 3 && i < len(b) && b[i] == ' '
}

// tsVal returns the TSval of a TCP header's timestamp option, or 0.
func tsVal(tcp []byte) uint32 {
	var c tcpConn
	c.noteTimestamps(tcp)
	if !c.tsOK {
		return 0
	}
	return c.tsRecent
}

// adoptedKey reads a TCP packet's key as the terminator files it (device, served), from either direction.
func adoptedKey(packet []byte, fromDevice bool) (tcpKey, *ipPacket, bool) {
	var p ipPacket
	if !parseIP(packet, &p) || p.proto != protoTCP {
		return tcpKey{}, nil, false
	}
	if fromDevice {
		return tcpKey{device: netip.AddrPortFrom(p.src, p.srcPort), served: netip.AddrPortFrom(p.dst, p.dstPort)}, &p, true
	}
	return tcpKey{device: netip.AddrPortFrom(p.dst, p.dstPort), served: netip.AddrPortFrom(p.src, p.srcPort)}, &p, true
}

// TakeFlow takes a device packet of an adopted flow (it then never reaches the tunnel) and reports whether it did.
// It costs one atomic load while nothing is adopted.
func (r *Resolver) TakeFlow(packet []byte) bool {
	if r.adoptedFlows.Load() == 0 {
		return false
	}
	key, p, ok := adoptedKey(packet, true)
	if !ok {
		return false
	}
	t := r.tcp
	t.mu.Lock()
	c := t.conns[key]
	if tb, buried := t.tombs[key]; c == nil && buried {
		// The device's closing segments after our FIN was acknowledged: taken, and a FIN acknowledged.
		if fin := p.transport[13]&tcpFIN != 0; fin || len(p.payload) > 0 {
			end := binary.BigEndian.Uint32(p.transport[4:]) + uint32(len(p.payload))
			if fin {
				end++
			}
			if seqLT(tb.ack, end) {
				tb.ack = end
				t.tombs[key] = tb
			}
			if fresh := tsVal(p.transport); fresh != 0 {
				tb.tsRecent = fresh
				t.tombs[key] = tb
			}
			t.emitC(&tcpConn{key: key, tsOK: tb.tsOK, tsRecent: tb.tsRecent, tsServer: tb.tsServer, tsAt: tb.tsAt}, tb.seq, tb.ack, tcpACK, nil)
		}
		t.mu.Unlock()
		return true
	}
	t.mu.Unlock()
	if c == nil || c.discard == nil {
		return false
	}
	t.segment(p)
	return true
}

// OwnsReply reports whether a packet from the tunnel belongs to an adopted flow: the server's side, reset, whose
// late packets must not reach the device.
func (r *Resolver) OwnsReply(packet []byte) bool {
	if r.adoptedFlows.Load() == 0 {
		return false
	}
	key, _, ok := adoptedKey(packet, false)
	if !ok {
		return false
	}
	r.tcp.mu.Lock()
	defer r.tcp.mu.Unlock()
	if _, buried := r.tcp.tombs[key]; buried {
		return true
	}
	c := r.tcp.conns[key]
	return c != nil && c.discard != nil
}
