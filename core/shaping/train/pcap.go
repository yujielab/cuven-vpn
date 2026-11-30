package train

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

const (
	pcapHeaderSize = 24
	pcapRecordSize = 16
	// maxPCAPRecord bounds one captured record, the libpcap maximum snapshot.
	maxPCAPRecord = 262144

	linkNull     = 0
	linkEthernet = 1
	linkRawBSD   = 12
	linkRaw      = 101
	linkLoop     = 108
	linkSLL      = 113
	linkIPv4     = 228
	linkIPv6     = 229
	linkSLL2     = 276

	protocolUDP = 17
)

// PCAPStats counts what ReadPCAP saw. It never records addresses.
type PCAPStats struct {
	Records   int // Records in the capture.
	UDP       int // Records holding a parseable first UDP fragment.
	Matched   int // UDP records with the server port on one side.
	Malformed int // Records with inconsistent IP or UDP headers.
}

// ReadPCAP reads a classic libpcap capture (microsecond or nanosecond
// timestamps, either byte order) and returns the UDP datagrams that have
// port as source or destination. A datagram to port is "up", one from it is
// "down"; Size is the UDP payload length from the UDP header, so a short
// snapshot length does not shorten it. Non-first IP fragments are skipped.
// Supported link types are null/loopback, Ethernet (with up to two VLAN tags),
// raw IP, Linux cooked v1 and v2. The pcapng format is not supported; convert
// it with "editcap -F pcap" first.
func ReadPCAP(r io.Reader, port uint16) (Trace, PCAPStats, error) {
	var stats PCAPStats
	if port == 0 {
		return nil, stats, errors.New("pcap: server port must be nonzero")
	}
	var header [pcapHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, stats, fmt.Errorf("pcap: read header: %w", err)
	}
	var order binary.ByteOrder
	var nanos bool
	switch binary.LittleEndian.Uint32(header[:4]) {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xa1b23c4d:
		order, nanos = binary.LittleEndian, true
	case 0xd4c3b2a1:
		order = binary.BigEndian
	case 0x4d3cb2a1:
		order, nanos = binary.BigEndian, true
	case 0x0a0d0d0a:
		return nil, stats, errors.New("pcap: pcapng is not supported; convert with editcap -F pcap")
	default:
		return nil, stats, errors.New("pcap: not a libpcap capture")
	}
	if major := order.Uint16(header[4:6]); major != 2 {
		return nil, stats, fmt.Errorf("pcap: unsupported version %d", major)
	}
	link := order.Uint32(header[20:24]) & 0x0fffffff // Upper bits carry FCS information.
	switch link {
	case linkNull, linkEthernet, linkRawBSD, linkRaw, linkLoop, linkSLL, linkIPv4, linkIPv6, linkSLL2:
	default:
		return nil, stats, fmt.Errorf("pcap: unsupported link type %d", link)
	}

	var trace Trace
	var record [pcapRecordSize]byte
	var data []byte
	var origin time.Duration
	for {
		if _, err := io.ReadFull(r, record[:]); err != nil {
			if err == io.EOF {
				break
			}
			if err == io.ErrUnexpectedEOF {
				return nil, stats, errors.New("pcap: truncated record header")
			}
			return nil, stats, err
		}
		seconds := order.Uint32(record[0:4])
		fraction := order.Uint32(record[4:8])
		captured := order.Uint32(record[8:12])
		if captured > maxPCAPRecord {
			return nil, stats, fmt.Errorf("pcap: record of %d bytes exceeds limit", captured)
		}
		if cap(data) < int(captured) {
			data = make([]byte, captured)
		}
		data = data[:captured]
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, stats, errors.New("pcap: truncated record")
		}
		stats.Records++
		if stats.Records > MaxTracePackets {
			return nil, stats, fmt.Errorf("pcap: more than %d records", MaxTracePackets)
		}
		src, dst, size, status := parseFrame(link, data)
		switch status {
		case frameMalformed:
			stats.Malformed++
			continue
		case frameOther:
			continue
		}
		stats.UDP++
		var dir = Up
		switch port {
		case dst:
		case src:
			dir = Down
		default:
			continue
		}
		stats.Matched++
		var at time.Duration
		if nanos {
			at = time.Duration(seconds)*time.Second + time.Duration(fraction)
		} else {
			at = time.Duration(seconds)*time.Second + time.Duration(fraction)*time.Microsecond
		}
		if len(trace) == 0 {
			origin = at
		}
		trace = append(trace, Packet{Time: at - origin, Dir: dir, Size: size, Kind: cuventransport.Data})
	}
	if len(trace) == 0 {
		return nil, stats, fmt.Errorf("pcap: no UDP datagrams on port %d", port)
	}
	sortTrace(trace)
	if trace[0].Time < 0 {
		shift := trace[0].Time
		for i := range trace {
			trace[i].Time -= shift
		}
	}
	return trace, stats, nil
}

type frameStatus int

const (
	frameUDP frameStatus = iota
	frameOther
	frameMalformed
)

// parseFrame extracts the UDP ports and payload length of a captured frame.
func parseFrame(link uint32, data []byte) (src, dst uint16, size int, status frameStatus) {
	var packet []byte
	switch link {
	case linkNull, linkLoop:
		if len(data) < 4 {
			return 0, 0, 0, frameMalformed
		}
		packet = data[4:] // The address family's byte order varies; use the IP version.
	case linkEthernet:
		if len(data) < 14 {
			return 0, 0, 0, frameMalformed
		}
		etherType := binary.BigEndian.Uint16(data[12:14])
		offset := 14
		for tags := 0; tags < 2 && (etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100); tags++ {
			if len(data) < offset+4 {
				return 0, 0, 0, frameMalformed
			}
			etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4
		}
		if etherType != 0x0800 && etherType != 0x86dd {
			return 0, 0, 0, frameOther
		}
		packet = data[offset:]
	case linkSLL:
		if len(data) < 16 {
			return 0, 0, 0, frameMalformed
		}
		if p := binary.BigEndian.Uint16(data[14:16]); p != 0x0800 && p != 0x86dd {
			return 0, 0, 0, frameOther
		}
		packet = data[16:]
	case linkSLL2:
		if len(data) < 20 {
			return 0, 0, 0, frameMalformed
		}
		if p := binary.BigEndian.Uint16(data[0:2]); p != 0x0800 && p != 0x86dd {
			return 0, 0, 0, frameOther
		}
		packet = data[20:]
	default: // Raw IP.
		packet = data
	}
	if len(packet) == 0 {
		return 0, 0, 0, frameMalformed
	}
	switch packet[0] >> 4 {
	case 4:
		return parseIPv4(packet)
	case 6:
		return parseIPv6(packet)
	}
	return 0, 0, 0, frameOther
}

func parseIPv4(packet []byte) (src, dst uint16, size int, status frameStatus) {
	if len(packet) < 20 {
		return 0, 0, 0, frameMalformed
	}
	headerLength := int(packet[0]&0x0f) * 4
	totalLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if headerLength < 20 || headerLength > len(packet) || totalLength < headerLength {
		return 0, 0, 0, frameMalformed
	}
	if packet[9] != protocolUDP {
		return 0, 0, 0, frameOther
	}
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if fragment&0x1fff != 0 {
		return 0, 0, 0, frameOther // Not the first fragment: no UDP header.
	}
	limit := -1
	if fragment&0x2000 == 0 { // Unfragmented: the UDP length must fit the IP packet.
		limit = totalLength - headerLength
	}
	return parseUDP(packet[headerLength:], limit)
}

func parseIPv6(packet []byte) (src, dst uint16, size int, status frameStatus) {
	if len(packet) < 40 {
		return 0, 0, 0, frameMalformed
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
	next := packet[6]
	offset := 40
	limit := payloadLength
	for range 8 {
		switch next {
		case protocolUDP:
			if limit >= 0 {
				limit -= offset - 40
				if limit < 0 {
					return 0, 0, 0, frameMalformed
				}
			}
			return parseUDP(packet[offset:], limit)
		case 0, 43, 60: // Hop-by-hop, routing and destination options.
			if len(packet) < offset+2 {
				return 0, 0, 0, frameMalformed
			}
			next = packet[offset]
			offset += (int(packet[offset+1]) + 1) * 8
		case 51: // Authentication header.
			if len(packet) < offset+2 {
				return 0, 0, 0, frameMalformed
			}
			next = packet[offset]
			offset += (int(packet[offset+1]) + 2) * 4
		case 44: // Fragment header.
			if len(packet) < offset+8 {
				return 0, 0, 0, frameMalformed
			}
			fragment := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			if fragment>>3 != 0 {
				return 0, 0, 0, frameOther
			}
			if fragment&1 != 0 {
				limit = -1 // More fragments follow: the IP length does not bound UDP.
			}
			next = packet[offset]
			offset += 8
		default:
			return 0, 0, 0, frameOther
		}
		if offset > len(packet) {
			return 0, 0, 0, frameMalformed
		}
	}
	return 0, 0, 0, frameOther
}

// parseUDP reads a UDP header. limit is the IP payload length when the
// datagram is unfragmented, or -1.
func parseUDP(segment []byte, limit int) (src, dst uint16, size int, status frameStatus) {
	if len(segment) < 8 {
		return 0, 0, 0, frameMalformed
	}
	length := int(binary.BigEndian.Uint16(segment[4:6]))
	if length < 8 || (limit >= 0 && length > limit) {
		return 0, 0, 0, frameMalformed // Includes IPv6 jumbograms, which set length 0.
	}
	return binary.BigEndian.Uint16(segment[0:2]), binary.BigEndian.Uint16(segment[2:4]), length - 8, frameUDP
}
