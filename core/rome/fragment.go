package rome

import (
	"encoding/binary"
	"errors"

	"github.com/quic-go/quic-go/quicvarint"
)

// Fragments of the experiment udpfec (SettingUDPFEC): an HTTP Datagram payload (§7.2) larger than the datagram room
// is split into up to MaxFragments pieces, each a message of its own on the FEC data flow (so each is numbered and
// repaired like any payload), instead of riding the session stream. A piece is
//
//	FECFragFlowID (varint) ‖ id (u16) ‖ index (u4) ‖ count (u4) ‖ bytes
//
// and the receiver joins the pieces of one id, in index order, back into the HTTP Datagram payload.

// FECFragFlowID marks a piece of a split payload inside an FEC envelope (never sent outside one).
const FECFragFlowID = 1<<32 + 2

// MaxFragments is the most pieces one payload is split into; a larger payload goes on the session stream.
const MaxFragments = 8

// FragmentHeader is a piece's header size.
var FragmentHeader = quicvarint.Len(FECFragFlowID) + 3

// Fragments splits b into pieces of at most room bytes each (header included), numbered id; nil when that would take
// more than MaxFragments pieces or fewer than two.
func Fragments(b []byte, id uint16, room int) [][]byte {
	per := room - FragmentHeader
	if per < 64 || len(b) <= room {
		return nil
	}
	n := (len(b) + per - 1) / per
	if n > MaxFragments {
		return nil
	}
	per = (len(b) + n - 1) / n // even pieces
	out := make([][]byte, 0, n)
	for i := range n {
		part := b[i*per : min(len(b), (i+1)*per)]
		p := quicvarint.Append(make([]byte, 0, FragmentHeader+len(part)), FECFragFlowID)
		p = binary.BigEndian.AppendUint16(p, id)
		p = append(p, byte(i)<<4|byte(n))
		out = append(out, append(p, part...))
	}
	return out
}

var errFragment = errors.New("rome: malformed fragment")

// reasmSlots is how many payloads a Reassembler joins at once; the oldest is dropped for a new one.
const reasmSlots = 8

// Reassembler joins pieces back into payloads. Not safe for concurrent use. Its memory is bounded: reasmSlots
// payloads of at most MaxFragments pieces.
type Reassembler struct {
	slots [reasmSlots]reasmSlot
	clock uint64
	// Dropped counts payloads given up incomplete (evicted).
	Dropped uint64
}

type reasmSlot struct {
	used  bool
	id    uint16
	count uint8
	have  uint8 // bit i: piece i arrived
	age   uint64
	parts [MaxFragments][]byte
}

// Add takes a piece, the bytes after FECFragFlowID, and returns the joined payload once its last piece arrived.
func (r *Reassembler) Add(b []byte) ([]byte, error) {
	if len(b) < 3 {
		return nil, errFragment
	}
	id := binary.BigEndian.Uint16(b)
	idx, count := b[2]>>4, b[2]&0x0f
	if count < 2 || count > MaxFragments || idx >= count {
		return nil, errFragment
	}
	r.clock++
	var s *reasmSlot
	for i := range r.slots {
		if r.slots[i].used && r.slots[i].id == id {
			s = &r.slots[i]
			break
		}
	}
	if s != nil && s.count != count {
		r.free(s) // an id reused with another shape: the old one is lost
		r.Dropped++
		s = nil
	}
	if s == nil {
		for i := range r.slots {
			if c := &r.slots[i]; !c.used {
				s = c
				break
			} else if s == nil || c.age < s.age {
				s = c
			}
		}
		if s.used {
			r.free(s)
			r.Dropped++
		}
		s.used, s.id, s.count = true, id, count
	}
	s.age = r.clock
	if s.have&(1<<idx) != 0 {
		return nil, nil // a duplicate
	}
	s.have |= 1 << idx
	s.parts[idx] = append(s.parts[idx][:0], b[3:]...)
	if s.have != 1<<count-1 {
		return nil, nil
	}
	var out []byte
	for i := range count {
		out = append(out, s.parts[i]...)
	}
	r.free(s)
	return out, nil
}

func (r *Reassembler) free(s *reasmSlot) {
	parts := s.parts
	*s = reasmSlot{}
	for i := range parts {
		s.parts[i] = parts[i][:0] // keep the buffers
	}
}
