//go:build advlab

package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// ReadPcap reduces a classic libpcap capture (Ethernet, raw IP or Linux cooked link types; IPv4 and IPv6 with
// hop-by-hop, routing and destination options headers; UDP and TCP) of a lab visit to one trace of the flows to
// serverPort: the side that sent a flow's first packet is the client, flows are numbered in order of appearance
// (at most 65536), times become relative to the first kept packet. A record's size is the transport payload in
// bytes (the UDP payload, the TCP segment's data) like the recording connections' sizes; a TCP segment without
// data is a ClassTCPControl record of size 1. UDP payloads are classified as QUIC by their header bits. IP
// fragments are skipped (their ports are not reliably visible) and counted in the trace's notes. Addresses,
// ports other than as roles, and every payload byte are dropped here: the result can be committed.
func ReadPcap(r io.Reader, serverPort uint16, meta trace.Meta) (*trace.Trace, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, errors.New("capture: no pcap header")
	}
	var order binary.ByteOrder
	nano := false
	switch binary.LittleEndian.Uint32(hdr[:4]) {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xa1b23c4d:
		order, nano = binary.LittleEndian, true
	case 0xd4c3b2a1:
		order = binary.BigEndian
	case 0x4d3cb2a1:
		order, nano = binary.BigEndian, true
	default:
		return nil, errors.New("capture: not a classic pcap file (pcapng is not read)")
	}
	link := order.Uint32(hdr[20:24])
	type flowKey struct {
		proto uint8
		a, b  netip.AddrPort
	}
	flows := map[flowKey]struct {
		client netip.AddrPort
		id     uint16
	}{}
	var start time.Time
	var records []trace.Record
	fragments := 0
	var rec [16]byte
	for {
		if _, err := io.ReadFull(r, rec[:]); err == io.EOF {
			break
		} else if err != nil {
			return nil, errors.New("capture: truncated record header")
		}
		sec, frac := order.Uint32(rec[:4]), order.Uint32(rec[4:8])
		capLen := order.Uint32(rec[8:12])
		if capLen > 1<<18 {
			return nil, errors.New("capture: record too large")
		}
		data := make([]byte, capLen)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, errors.New("capture: truncated record")
		}
		ns := int64(frac) * 1000
		if nano {
			ns = int64(frac)
		}
		at := time.Unix(int64(sec), ns)
		ip, ok := linkPayload(link, data)
		if !ok {
			continue
		}
		p, ok := parseIP(ip)
		if p.fragment {
			fragments++
			continue
		}
		if !ok || (p.src.Port() != serverPort && p.dst.Port() != serverPort) {
			continue
		}
		a, b := p.src, p.dst
		if b.Addr().Less(a.Addr()) || (a.Addr() == b.Addr() && b.Port() < a.Port()) {
			a, b = b, a
		}
		key := flowKey{p.proto, a, b}
		f, seen := flows[key]
		if !seen {
			if len(flows) > 0xffff {
				return nil, errors.New("capture: more than 65536 flows")
			}
			f.client, f.id = p.src, uint16(len(flows))
			flows[key] = f
		}
		if start.IsZero() {
			start = at
		}
		dir := trace.Down
		if p.src == f.client {
			dir = trace.Up
		}
		class := trace.ClassTCP
		size := p.payload
		switch {
		case p.proto == 17:
			class = classifyDatagram(p.first)
		case p.payload == 0:
			class, size = trace.ClassTCPControl, 1
		}
		if size <= 0 {
			continue
		}
		records = append(records, trace.Record{T: at.Sub(start), Dir: dir, Size: min(size, trace.MaxSize),
			Class: class, Flow: f.id})
	}
	t := &trace.Trace{Meta: meta, Records: trace.Normalize(records)}
	if fragments > 0 {
		t.Meta.Notes = strings.TrimSpace(fmt.Sprintf("%s skipped-ip-fragments=%d", t.Meta.Notes, fragments))
	}
	return t, t.Validate()
}

type packet struct {
	fragment       bool
	proto          uint8
	src, dst       netip.AddrPort
	payload, total int
	first          []byte // the first payload bytes (UDP), for classification only
}

// linkPayload strips the link layer: 1 Ethernet, 101 raw IP, 113 Linux cooked.
func linkPayload(link uint32, d []byte) ([]byte, bool) {
	switch link {
	case 1:
		if len(d) < 14 {
			return nil, false
		}
		et := binary.BigEndian.Uint16(d[12:14])
		d = d[14:]
		if et == 0x8100 && len(d) >= 4 {
			et, d = binary.BigEndian.Uint16(d[2:4]), d[4:]
		}
		return d, et == 0x0800 || et == 0x86dd
	case 101:
		return d, true
	case 113:
		if len(d) < 16 {
			return nil, false
		}
		proto := binary.BigEndian.Uint16(d[14:16])
		return d[16:], proto == 0x0800 || proto == 0x86dd
	}
	return nil, false
}

func parseIP(d []byte) (packet, bool) {
	var p packet
	var l4 []byte
	var src, dst netip.Addr
	switch {
	case len(d) >= 20 && d[0]>>4 == 4:
		ihl := int(d[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(d[2:4]))
		if ihl < 20 || len(d) < ihl || total < ihl {
			return p, false
		}
		if flags := binary.BigEndian.Uint16(d[6:8]); flags&0x1fff != 0 || flags&0x2000 != 0 {
			p.fragment = true
			return p, false
		}
		p.proto, p.total = d[9], total
		src, dst = netip.AddrFrom4([4]byte(d[12:16])), netip.AddrFrom4([4]byte(d[16:20]))
		l4 = d[ihl:min(total, len(d))]
		p.payload = total - ihl
	case len(d) >= 40 && d[0]>>4 == 6:
		plen := int(binary.BigEndian.Uint16(d[4:6]))
		p.proto, p.total = d[6], 40+plen
		src, dst = netip.AddrFrom16([16]byte(d[8:24])), netip.AddrFrom16([16]byte(d[24:40]))
		l4 = d[40:min(40+plen, len(d))]
		p.payload = plen
		// Extension headers: hop-by-hop (0), routing (43), destination options (60); a fragment (44) is skipped.
		for p.proto == 0 || p.proto == 43 || p.proto == 60 || p.proto == 44 {
			if p.proto == 44 {
				p.fragment = true
				return p, false
			}
			if len(l4) < 8 {
				return p, false
			}
			n := 8 + int(l4[1])*8
			if len(l4) < n {
				return p, false
			}
			p.proto, l4, p.payload = l4[0], l4[n:], p.payload-n
		}
	default:
		return p, false
	}
	switch p.proto {
	case 17:
		if len(l4) < 8 {
			return p, false
		}
		p.payload -= 8
		p.first = l4[8:min(len(l4), 9)]
	case 6:
		if len(l4) < 20 {
			return p, false
		}
		off := int(l4[12]>>4) * 4
		if off < 20 {
			return p, false
		}
		p.payload -= off
	default:
		return p, false
	}
	p.src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4[0:2]))
	p.dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:4]))
	return p, p.payload >= 0
}
