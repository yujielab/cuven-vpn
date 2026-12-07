//go:build fieldlab

package privacy

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
	"github.com/yujielab/cuven-vpn/core/internal/tlshello"
)

// Packet is one captured IPv4 TCP or UDP packet with its transport payload. Captures stay on the lab machine; only
// the derived figures are written out.
type Packet struct {
	At       time.Duration // since the capture's first packet
	Time     time.Time     // absolute
	Src, Dst netip.AddrPort
	UDP      bool
	SYN      bool
	Payload  []byte
}

// ReadPcap reads a classic pcap file of Ethernet or Linux-cooked frames (tcpdump -w on a veth) and returns its IPv4
// TCP and UDP packets. Other frames are skipped.
func ReadPcap(path string) ([]Packet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 24 {
		return nil, errors.New("privacy: no pcap header")
	}
	var order binary.ByteOrder = binary.LittleEndian
	nano := false
	switch binary.LittleEndian.Uint32(data) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		nano = true
	case 0xd4c3b2a1:
		order = binary.BigEndian
	case 0x4d3cb2a1:
		order, nano = binary.BigEndian, true
	default:
		return nil, errors.New("privacy: not a pcap file")
	}
	link := order.Uint32(data[20:24])
	var out []Packet
	var first time.Time
	for p := data[24:]; len(p) >= 16; {
		sec, frac, size := order.Uint32(p), order.Uint32(p[4:]), int(order.Uint32(p[8:]))
		if len(p) < 16+size {
			break
		}
		frame := p[16 : 16+size]
		p = p[16+size:]
		at := time.Unix(int64(sec), int64(frac)*1000)
		if nano {
			at = time.Unix(int64(sec), int64(frac))
		}
		if first.IsZero() {
			first = at
		}
		var ip []byte
		switch link {
		case 1: // Ethernet
			if len(frame) < 14 || binary.BigEndian.Uint16(frame[12:]) != 0x0800 {
				continue
			}
			ip = frame[14:]
		case 113: // Linux cooked
			if len(frame) < 16 || binary.BigEndian.Uint16(frame[14:]) != 0x0800 {
				continue
			}
			ip = frame[16:]
		case 12, 101, 228: // raw IP (a TUN device), as DLT_RAW on Linux, LINKTYPE_RAW and LINKTYPE_IPV4
			if len(frame) < 1 || frame[0]>>4 != 4 {
				continue
			}
			ip = frame
		default:
			continue
		}
		if pk, ok := parseIPv4(ip); ok {
			pk.At, pk.Time = at.Sub(first), at
			out = append(out, pk)
		}
	}
	return out, nil
}

func parseIPv4(ip []byte) (Packet, bool) {
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return Packet{}, false
	}
	ihl := int(ip[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ip[2:]))
	if ihl < 20 || total < ihl || total > len(ip) || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 {
		return Packet{}, false
	}
	src, _ := netip.AddrFromSlice(ip[12:16])
	dst, _ := netip.AddrFromSlice(ip[16:20])
	body := ip[ihl:total]
	switch ip[9] {
	case 6:
		if len(body) < 20 {
			return Packet{}, false
		}
		off := int(body[12]>>4) * 4
		if off < 20 || off > len(body) {
			return Packet{}, false
		}
		return Packet{Src: netip.AddrPortFrom(src, binary.BigEndian.Uint16(body)), Dst: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(body[2:])),
			SYN: body[13]&0x02 != 0 && body[13]&0x10 == 0, Payload: body[off:]}, true
	case 17:
		if len(body) < 8 {
			return Packet{}, false
		}
		return Packet{Src: netip.AddrPortFrom(src, binary.BigEndian.Uint16(body)), Dst: netip.AddrPortFrom(dst, binary.BigEndian.Uint16(body[2:])),
			UDP: true, Payload: body[8:]}, true
	}
	return Packet{}, false
}

// Hello is what a ClientHello shows a passive observer.
type Hello struct {
	SNI       string   `json:"sni"`
	ALPN      []string `json:"alpn,omitempty"`
	Groups    []uint16 `json:"groups,omitempty"`    // supported_groups
	KeyShares []uint16 `json:"keyShares,omitempty"` // key_share groups
	// PostQuantum is true when a key share uses a hybrid ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768,
	// SecP384r1MLKEM1024) or the draft Kyber hybrid.
	PostQuantum bool `json:"postQuantum"`
	SessionID   int  `json:"sessionIdLen"`
	Resumption  bool `json:"resumption"` // a pre_shared_key extension (a resumed, linkable session)
	QUIC        bool `json:"quic"`
}

// Hybrid post-quantum key-exchange groups.
var pqGroups = map[uint16]bool{0x11ec: true, 0x11eb: true, 0x11ed: true, 0x6399: true}

func parseHello(handshake []byte, quic bool) (Hello, bool) {
	h, ok := tlshello.ParseClientHello(handshake)
	if !ok {
		return Hello{}, false
	}
	out := Hello{SessionID: len(h.SessionID), QUIC: quic}
	for typ, data := range h.Each {
		switch typ {
		case 0: // server_name
			if len(data) > 5 && data[2] == 0 {
				n := int(binary.BigEndian.Uint16(data[3:]))
				if 5+n <= len(data) {
					out.SNI = string(data[5 : 5+n])
				}
			}
		case 16: // ALPN
			if len(data) >= 2 {
				for l := data[2:]; len(l) > 0 && int(l[0]) < len(l); l = l[1+int(l[0]):] {
					out.ALPN = append(out.ALPN, string(l[1:1+int(l[0])]))
				}
			}
		case 10: // supported_groups
			if len(data) >= 2 {
				for g := range tlshello.U16s(data[2:]) {
					out.Groups = append(out.Groups, g)
				}
			}
		case 51: // key_share
			if len(data) >= 2 {
				for e := data[2:]; len(e) >= 4; {
					g, n := binary.BigEndian.Uint16(e), int(binary.BigEndian.Uint16(e[2:]))
					if 4+n > len(e) {
						break
					}
					out.KeyShares = append(out.KeyShares, g)
					out.PostQuantum = out.PostQuantum || pqGroups[g]
					e = e[4+n:]
				}
			}
		case 41: // pre_shared_key
			out.Resumption = true
		}
	}
	return out, true
}

// ClientHellos returns the ClientHello of every connection from client to server in the capture, in order: TLS over
// TCP (the first records of each connection, reassembled) and QUIC Initials (decrypted with the version's Initial
// keys, as any observer can).
func ClientHellos(packets []Packet, server netip.AddrPort) []Hello {
	var out []Hello
	streams := map[netip.AddrPort][]byte{}
	done := map[netip.AddrPort]bool{}
	var order []netip.AddrPort
	opener := quicinitial.NewOpener()
	assemblies := map[string]*quicinitial.Assembly{}
	for _, p := range packets {
		if p.Dst != server || len(p.Payload) == 0 {
			continue
		}
		if p.UDP {
			_, dcid, ok := quicinitial.DCID(p.Payload)
			if !ok {
				continue
			}
			key := string(dcid)
			a := assemblies[key]
			if a == nil {
				a = &quicinitial.Assembly{}
				a.Reset()
				assemblies[key] = a
			} else if a.Hello() != nil {
				continue
			}
			if opener.Open(p.Payload, a) == quicinitial.Done {
				if h, ok := parseHello(a.Hello(), true); ok {
					out = append(out, h)
				}
			}
			continue
		}
		if done[p.Src] {
			continue
		}
		if _, seen := streams[p.Src]; !seen {
			order = append(order, p.Src)
		}
		streams[p.Src] = append(streams[p.Src], p.Payload...)
		s := streams[p.Src]
		// A TLS record (type 22) holding a handshake; gather records until the ClientHello is whole.
		var hs []byte
		for r := s; len(r) >= 5 && r[0] == 22; {
			n := int(binary.BigEndian.Uint16(r[3:]))
			if len(r) < 5+n {
				break
			}
			hs = append(hs, r[5:5+n]...)
			r = r[5+n:]
		}
		if len(hs) >= 4 && len(hs) >= 4+int(hs[1])<<16|int(hs[2])<<8|int(hs[3]) {
			done[p.Src] = true
			if h, ok := parseHello(hs, false); ok {
				out = append(out, h)
			}
		} else if len(s) > 0 && s[0] != 22 || len(s) > 1<<16 {
			done[p.Src] = true // not TLS
		}
	}
	return out
}

// FirstPayloads returns the first n client-to-server payloads of each flow (by client port), flows in order of their
// first packet.
func FirstPayloads(packets []Packet, server netip.AddrPort, n int) [][][]byte {
	flows := map[netip.AddrPort][][]byte{}
	var order []netip.AddrPort
	for _, p := range packets {
		if p.Dst != server || len(p.Payload) == 0 {
			continue
		}
		if _, seen := flows[p.Src]; !seen {
			order = append(order, p.Src)
		}
		if len(flows[p.Src]) < n {
			flows[p.Src] = append(flows[p.Src], slices.Clone(p.Payload))
		}
	}
	var out [][][]byte
	for _, f := range order {
		out = append(out, flows[f])
	}
	return out
}

// StableBytes compares the first client payload of two sessions: it returns how many byte positions hold the same
// value in both, and the length of the common prefix. Fixed protocol bytes (a TLS record header, a WireGuard message
// type) are expected; anything beyond is a candidate stable identifier across sessions.
func StableBytes(a, b []byte) (same, prefix int) {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] == b[i] {
			same++
			if prefix == i {
				prefix++
			}
		}
	}
	return same, prefix
}

// Exchange is one burst of packets between client and server (see ExchangeGap).
type Exchange struct {
	StartMs   int64 `json:"startMs"` // since the window began
	EndMs     int64 `json:"endMs"`   // its last packet, since the window began
	Packets   int   `json:"packets"`
	Up        int   `json:"up"`   // client to server
	Down      int   `json:"down"` // server to client
	UpBytes   int   `json:"upBytes"`
	DownBytes int   `json:"downBytes"` // transport payload bytes
}

// Exchanges lists the exchanges between client and server in [from, to).
func Exchanges(packets []Packet, server netip.AddrPort, from, to time.Time) []Exchange {
	var out []Exchange
	var last time.Time
	for _, p := range packets {
		if (p.Dst != server && p.Src != server) || p.Time.Before(from) || !p.Time.Before(to) {
			continue
		}
		if last.IsZero() || p.Time.Sub(last) >= ExchangeGap {
			out = append(out, Exchange{StartMs: p.Time.Sub(from).Milliseconds()})
		}
		e := &out[len(out)-1]
		e.EndMs = p.Time.Sub(from).Milliseconds()
		e.Packets++
		if p.Dst == server {
			e.Up++
			e.UpBytes += len(p.Payload)
		} else {
			e.Down++
			e.DownBytes += len(p.Payload)
		}
		last = p.Time
	}
	return out
}

// ExchangeGap is the silence that separates two idle exchanges: packets closer than this (a QUIC PING and the
// peer's ACK, a keepalive and its reply) are one exchange.
const ExchangeGap = 500 * time.Millisecond

// Idle returns the packets between client and server, either way, in [from, to) (an idle tunnel's keepalives), how
// many exchanges they form (see ExchangeGap), and the gaps between the starts of consecutive exchanges, sorted.
func Idle(packets []Packet, server netip.AddrPort, from, to time.Time) (count, exchanges int, gaps []time.Duration) {
	var last, start time.Time
	for _, p := range packets {
		if (p.Dst != server && p.Src != server) || p.Time.Before(from) || !p.Time.Before(to) {
			continue
		}
		count++
		if last.IsZero() || p.Time.Sub(last) >= ExchangeGap {
			if !start.IsZero() {
				gaps = append(gaps, p.Time.Sub(start))
			}
			start = p.Time
			exchanges++
		}
		last = p.Time
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
	return count, exchanges, gaps
}

// Median returns the median of sorted durations, or 0.
func Median(d []time.Duration) time.Duration {
	if len(d) == 0 {
		return 0
	}
	return d[len(d)/2]
}
