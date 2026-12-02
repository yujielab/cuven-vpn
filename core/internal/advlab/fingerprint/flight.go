//go:build advlab

package fingerprint

import (
	"errors"

	"github.com/yujielab/cuven-vpn/core/internal/tlshello"
)

// Flight is a client's first QUIC flight: the datagrams up to the one that completes the ClientHello.
type Flight struct {
	Datagrams []int    // UDP payload sizes
	Packets   []Packet // the Initial packets, in order
	Frames    [][]Frame
	Hello     *tlshello.Hello // parsed from the reassembled CRYPTO stream
	Raw       []byte          // the ClientHello handshake message
	Params    []TransportParameter
}

// TransportParameter is one QUIC transport parameter (RFC 9000 §18) as encoded.
type TransportParameter struct {
	ID    uint64
	Value []byte
}

// QUIC's transport-parameters extension.
const extQUICParams = 0x39

var errFlight = errors.New("fingerprint: the datagrams do not hold a whole ClientHello")

// ParseFlight opens a connection's first client datagrams, in the order sent, and stops at the one that completes
// the ClientHello. Datagrams after it are ignored.
func ParseFlight(datagrams [][]byte) (*Flight, error) {
	f := &Flight{}
	var all []Frame
	var dcid []byte
	for _, d := range datagrams {
		packets, err := OpenDatagram(d, dcid)
		if err != nil {
			return nil, err
		}
		if dcid == nil {
			dcid = packets[0].DCID
		}
		f.Datagrams = append(f.Datagrams, len(d))
		for _, p := range packets {
			frames, err := Frames(p.Payload)
			if err != nil {
				return nil, err
			}
			f.Packets = append(f.Packets, p)
			f.Frames = append(f.Frames, frames)
			all = append(all, frames...)
		}
		stream, err := Reassemble(all)
		if err != nil {
			return nil, err
		}
		switch r, h := tlshello.ParseHello(stream); r {
		case tlshello.Done:
			f.Hello = h
			f.Raw = stream[:4+int(stream[1])<<16|int(stream[2])<<8|int(stream[3])]
			if e := h.Extension(extQUICParams); e != nil {
				if f.Params, err = ParseTransportParameters(e.Data); err != nil {
					return nil, err
				}
			}
			return f, nil
		case tlshello.Invalid:
			return nil, errFlight
		}
	}
	return nil, errFlight
}

// ParseTransportParameters decodes an encoded transport-parameter list.
func ParseTransportParameters(b []byte) ([]TransportParameter, error) {
	var out []TransportParameter
	for len(b) > 0 {
		var p TransportParameter
		var n uint64
		var ok bool
		if p.ID, b, ok = varint(b); !ok {
			return nil, errFlight
		}
		if n, b, ok = varint(b); !ok || n > uint64(len(b)) {
			return nil, errFlight
		}
		p.Value, b = b[:n], b[n:]
		out = append(out, p)
	}
	return out, nil
}

// IsGreaseParam reports a reserved transport parameter ID (27 + 31·N, RFC 9000 §18.1).
func IsGreaseParam(id uint64) bool { return id >= 27 && (id-27)%31 == 0 }

// IsGrease reports a GREASE TLS value (RFC 8701).
func IsGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }
