package h2lite

import (
	"errors"
	"fmt"
)

// HeaderField is one header field. Sensitive fields are encoded as never indexed (RFC 7541 §6.2.3).
type HeaderField struct {
	Name, Value string
	Sensitive   bool
}

// size is the field's size for the dynamic table and the header list (RFC 7541 §4.1).
func (f HeaderField) size() uint32 { return uint32(len(f.Name) + len(f.Value) + 32) }

// staticTable is RFC 7541 Appendix A; index i+1 is staticTable[i].
var staticTable = [...]HeaderField{
	{Name: ":authority"}, {Name: ":method", Value: "GET"}, {Name: ":method", Value: "POST"},
	{Name: ":path", Value: "/"}, {Name: ":path", Value: "/index.html"}, {Name: ":scheme", Value: "http"},
	{Name: ":scheme", Value: "https"}, {Name: ":status", Value: "200"}, {Name: ":status", Value: "204"},
	{Name: ":status", Value: "206"}, {Name: ":status", Value: "304"}, {Name: ":status", Value: "400"},
	{Name: ":status", Value: "404"}, {Name: ":status", Value: "500"}, {Name: "accept-charset"},
	{Name: "accept-encoding", Value: "gzip, deflate"}, {Name: "accept-language"}, {Name: "accept-ranges"},
	{Name: "accept"}, {Name: "access-control-allow-origin"}, {Name: "age"}, {Name: "allow"},
	{Name: "authorization"}, {Name: "cache-control"}, {Name: "content-disposition"}, {Name: "content-encoding"},
	{Name: "content-language"}, {Name: "content-length"}, {Name: "content-location"}, {Name: "content-range"},
	{Name: "content-type"}, {Name: "cookie"}, {Name: "date"}, {Name: "etag"}, {Name: "expect"}, {Name: "expires"},
	{Name: "from"}, {Name: "host"}, {Name: "if-match"}, {Name: "if-modified-since"}, {Name: "if-none-match"},
	{Name: "if-range"}, {Name: "if-unmodified-since"}, {Name: "last-modified"}, {Name: "link"}, {Name: "location"},
	{Name: "max-forwards"}, {Name: "proxy-authenticate"}, {Name: "proxy-authorization"}, {Name: "range"},
	{Name: "referer"}, {Name: "refresh"}, {Name: "retry-after"}, {Name: "server"}, {Name: "set-cookie"},
	{Name: "strict-transport-security"}, {Name: "transfer-encoding"}, {Name: "user-agent"}, {Name: "vary"},
	{Name: "via"}, {Name: "www-authenticate"},
}

// dynamicTable is the HPACK dynamic table (RFC 7541 §2.3.2): newest entry first.
type dynamicTable struct {
	entries []HeaderField // oldest first; index 1 is the last element
	size    uint32
	max     uint32
}

func (t *dynamicTable) len() int { return len(t.entries) }

// at returns dynamic index i (1 = newest).
func (t *dynamicTable) at(i int) HeaderField { return t.entries[len(t.entries)-i] }

func (t *dynamicTable) setMax(max uint32) {
	t.max = max
	t.evict(0)
}

// evict drops the oldest entries until room more bytes fit.
func (t *dynamicTable) evict(room uint32) {
	n := 0
	for n < len(t.entries) && t.size+room > t.max {
		t.size -= t.entries[n].size()
		n++
	}
	if n > 0 {
		clear(t.entries[:n])
		t.entries = append(t.entries[:0], t.entries[n:]...)
	}
}

// add inserts f; an entry larger than the table empties it (RFC 7541 §4.4).
func (t *dynamicTable) add(f HeaderField) {
	s := f.size()
	t.evict(s)
	if s > t.max {
		return
	}
	f.Sensitive = false
	t.entries = append(t.entries, f)
	t.size += s
}

// lookup returns the best index for f: an exact match, else a name match (exact false), else 0.
func lookup(t *dynamicTable, f HeaderField) (index int, exact bool) {
	for i, e := range staticTable {
		if e.Name == f.Name {
			if e.Value == f.Value {
				return i + 1, true
			}
			if index == 0 {
				index = i + 1
			}
		}
	}
	for i := 1; i <= t.len(); i++ {
		e := t.at(i)
		if e.Name == f.Name {
			if e.Value == f.Value {
				return len(staticTable) + i, true
			}
			if index == 0 {
				index = len(staticTable) + i
			}
		}
	}
	return index, false
}

// appendInt appends an HPACK integer (RFC 7541 §5.1) with an n-bit prefix whose high bits are first.
func appendInt(dst []byte, first byte, n uint, v uint64) []byte {
	limit := uint64(1)<<n - 1
	if v < limit {
		return append(dst, first|byte(v))
	}
	dst = append(dst, first|byte(limit))
	v -= limit
	for v >= 128 {
		dst = append(dst, byte(v&0x7f)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// appendString appends an HPACK string literal, Huffman-encoded when that is shorter (or when huffman is forced).
func appendString(dst []byte, s string, huffman Huffman) []byte {
	h := huffmanLength(s)
	use := huffman == HuffmanAlways || (huffman == HuffmanShorter && h < len(s))
	if use {
		dst = appendInt(dst, 0x80, 7, uint64(h))
		return appendHuffman(dst, s)
	}
	dst = appendInt(dst, 0, 7, uint64(len(s)))
	return append(dst, s...)
}

// Huffman says when the encoder Huffman-codes strings.
type Huffman uint8

const (
	HuffmanShorter Huffman = iota // when shorter, as Chrome, curl and Go do
	HuffmanAlways
	HuffmanNever
)

// Indexing says how the encoder treats a field that is not in a table.
type Indexing uint8

const (
	IndexIncremental Indexing = iota // literal with incremental indexing (RFC 7541 §6.2.1)
	IndexNone                        // literal without indexing (§6.2.2)
)

// Encoder is an HPACK encoder.
type Encoder struct {
	table   dynamicTable
	pending bool // a dynamic table size update is due at the start of the next block
	minSeen uint32
	// Huffman and Indexing set the encoding policy (a persona chooses them).
	Huffman  Huffman
	Indexing Indexing
}

// NewEncoder returns an encoder with a dynamic table of maxSize bytes (4096 is the protocol default).
func NewEncoder(maxSize uint32) *Encoder {
	return &Encoder{table: dynamicTable{max: maxSize}, minSeen: maxSize}
}

// SetMaxTableSize changes the dynamic table size, which the peer's SETTINGS_HEADER_TABLE_SIZE bounds; the update is
// signalled at the start of the next header block.
func (e *Encoder) SetMaxTableSize(size uint32) {
	if !e.pending {
		if size == e.table.max {
			return
		}
		e.minSeen = size
	}
	e.minSeen = min(e.minSeen, size)
	e.table.setMax(size)
	e.pending = true
}

// AppendBlock appends the header block of fields to dst.
func (e *Encoder) AppendBlock(dst []byte, fields []HeaderField) []byte {
	if e.pending {
		if e.minSeen < e.table.max {
			dst = appendInt(dst, 0x20, 5, uint64(e.minSeen))
		}
		dst = appendInt(dst, 0x20, 5, uint64(e.table.max))
		e.pending, e.minSeen = false, e.table.max
	}
	for _, f := range fields {
		dst = e.appendField(dst, f)
	}
	return dst
}

func (e *Encoder) appendField(dst []byte, f HeaderField) []byte {
	index, exact := lookup(&e.table, f)
	if exact && !f.Sensitive {
		return appendInt(dst, 0x80, 7, uint64(index))
	}
	switch {
	case f.Sensitive:
		dst = appendInt(dst, 0x10, 4, uint64(index))
	case e.Indexing == IndexNone:
		dst = appendInt(dst, 0x00, 4, uint64(index))
	default:
		dst = appendInt(dst, 0x40, 6, uint64(index))
		e.table.add(f)
	}
	if index == 0 {
		dst = appendString(dst, f.Name, e.Huffman)
	}
	return appendString(dst, f.Value, e.Huffman)
}

var (
	errHPACK = errors.New("h2lite: HPACK decoding error")
	// errStringTooLong is a single header string longer than the list limit: a connection error, as x/net's
	// SetMaxStringLength makes it (its server answers GOAWAY COMPRESSION_ERROR).
	errStringTooLong      = fmt.Errorf("%w: a header string longer than the header list limit", errHPACK)
	errHeaderListTooLarge = errors.New("h2lite: header list too large")
)

// Decoder is an HPACK decoder with bounded memory.
type Decoder struct {
	table dynamicTable
	// allowed is the largest dynamic table size the peer may choose: our SETTINGS_HEADER_TABLE_SIZE.
	allowed uint32
	// MaxListSize bounds the decoded header list (RFC 9113 SETTINGS_MAX_HEADER_LIST_SIZE accounting).
	MaxListSize uint32
}

// NewDecoder returns a decoder that allows a dynamic table of up to tableSize bytes and header lists of up to
// maxListSize bytes.
func NewDecoder(tableSize, maxListSize uint32) *Decoder {
	return &Decoder{table: dynamicTable{max: tableSize}, allowed: tableSize, MaxListSize: maxListSize}
}

// readInt decodes an HPACK integer with an n-bit prefix from p.
func readInt(p []byte, n uint) (uint64, []byte, error) {
	if len(p) == 0 {
		return 0, p, errHPACK
	}
	limit := uint64(1)<<n - 1
	v := uint64(p[0]) & limit
	p = p[1:]
	if v < limit {
		return v, p, nil
	}
	for shift := uint(0); ; shift += 7 {
		if len(p) == 0 || shift > 28 {
			return 0, p, errHPACK // an integer this long is never valid here (≤ 2^32)
		}
		b := p[0]
		p = p[1:]
		v += uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			if v > 1<<32 {
				return 0, p, errHPACK
			}
			return v, p, nil
		}
	}
}

func (d *Decoder) readString(p []byte, limit int) (string, []byte, error) {
	if limit < 0 {
		return "", p, errStringTooLong
	}
	if len(p) == 0 {
		return "", p, errHPACK
	}
	huffman := p[0]&0x80 != 0
	n, p, err := readInt(p, 7)
	if err != nil {
		return "", p, err
	}
	if n > uint64(len(p)) {
		return "", p, errHPACK
	}
	// The encoded length counts too, Huffman or not, as in x/net (hpack.go: strLen > maxStrLen).
	if n > uint64(limit) {
		return "", p[n:], errStringTooLong
	}
	raw := p[:n]
	p = p[n:]
	if !huffman {
		if len(raw) > limit {
			return "", p, errStringTooLong
		}
		return string(raw), p, nil
	}
	decoded, err := appendHuffmanDecode(make([]byte, 0, min(limit, len(raw)*8/5+1)), raw, limit)
	if err != nil {
		return "", p, err
	}
	return string(decoded), p, nil
}

func (d *Decoder) field(index uint64) (HeaderField, error) {
	switch {
	case index == 0:
		return HeaderField{}, errHPACK
	case index <= uint64(len(staticTable)):
		return staticTable[index-1], nil
	case index-uint64(len(staticTable)) <= uint64(d.table.len()):
		return d.table.at(int(index - uint64(len(staticTable)))), nil
	}
	return HeaderField{}, fmt.Errorf("%w: index %d out of range", errHPACK, index)
}

// Decode decodes one complete header block and calls emit for each field. Errors are connection errors
// (COMPRESSION_ERROR), a single string longer than MaxListSize included, except errHeaderListTooLarge: once the
// fields together pass MaxListSize, Decode emits no more of them but decodes the rest of the block, so the dynamic
// table stays consistent and the connection can go on (a server answers that request with 431, as x/net does). The
// caller bounds the block's size.
func (d *Decoder) Decode(block []byte, emit func(HeaderField) error) error {
	var listSize uint32
	over := false
	start := true
	for p := block; len(p) > 0; {
		b := p[0]
		var f HeaderField
		var err error
		switch {
		case b&0x80 != 0: // indexed
			var index uint64
			if index, p, err = readInt(p, 7); err != nil {
				return err
			}
			if f, err = d.field(index); err != nil {
				return err
			}
			start = false
		case b&0xe0 == 0x20: // dynamic table size update: first in a block, or later while the table is empty
			// (x/net's rule: !firstField && dynTab.size > 0 is the error; any representation, a size update
			// included, ends firstField, so a second leading update is refused too while the table holds entries)
			if !start && d.table.size > 0 {
				return errHPACK
			}
			var size uint64
			if size, p, err = readInt(p, 5); err != nil {
				return err
			}
			if size > uint64(d.allowed) {
				return errHPACK
			}
			d.table.setMax(uint32(size))
			start = false
			continue
		default:
			start = false
			prefix, incremental := uint(4), false
			if b&0xc0 == 0x40 {
				prefix, incremental = 6, true
			}
			sensitive := b&0xf0 == 0x10
			var index uint64
			if index, p, err = readInt(p, prefix); err != nil {
				return err
			}
			// A single string may be as long as the whole list limit, as in x/net (SetMaxStringLength); a longer one
			// is a connection error. Past the cumulative limit strings are still decoded whole (the table must stay
			// consistent), each within that bound.
			room := int(d.MaxListSize)
			if index == 0 {
				if f.Name, p, err = d.readString(p, room); err != nil {
					return err
				}
			} else {
				var named HeaderField
				if named, err = d.field(index); err != nil {
					return err
				}
				f.Name = named.Name
			}
			if f.Value, p, err = d.readString(p, room); err != nil { // each string on its own, as x/net
				return err
			}
			f.Sensitive = sensitive
			if incremental {
				d.table.add(f)
			}
		}
		if over {
			continue
		}
		if listSize += f.size(); listSize > d.MaxListSize {
			over = true
			continue
		}
		if err := emit(f); err != nil {
			return err
		}
	}
	if over {
		return errHeaderListTooLarge
	}
	return nil
}

// SetAllowedTableSize changes our SETTINGS_HEADER_TABLE_SIZE once the peer has acknowledged it.
func (d *Decoder) SetAllowedTableSize(size uint32) {
	d.allowed = size
	if d.table.max > size {
		d.table.setMax(size)
	}
}
