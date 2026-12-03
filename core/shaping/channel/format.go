// Package channel is the runtime of DESIGN12-U1, the provable size channel:
// precomputed tables that post-process the default bucket padding draw.
//
// For an envelope of unpadded length minWire under limit maxWire the policy
// first draws d = cuventransport.BucketSize(random, minWire, maxWire), exactly
// today's default padding, then lengthens it to w >= d with probability
// Q(w|d) read from the table of the largest grid limit G <= maxWire. Choose
// reads only d and state that is a function of earlier draws and outputs
// (the padding budget); it has no length, kind or timing parameter. Since W
// is then a randomised function of the default draws alone, the sizes cannot
// reveal more about true lengths than default padding does, for any traffic
// (data-processing inequality; core/shaping/channel/solve computes both sides
// exactly). Every structurally valid table is safe by this argument, so the
// structural check in Parse is the safety proof for a module-supplied table.
//
// Tables are solved offline by cuven-shaper-train -solve; nothing is solved
// on a device.
package channel

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Format limits (DESIGN12 §3.3).
const (
	// Step is the output granularity: outputs are multiples of Step, bucket
	// values or the table's limit.
	Step = 16
	// MaxTables bounds the grid limits of one file, envelope and packet
	// units together.
	MaxTables = 10
	// MaxRows bounds the draw classes of one table.
	MaxRows = 16
	// MaxFileSize bounds an encoded file.
	MaxFileSize = 40 << 10
	// WeightTotal is the sum of a row's integer weights.
	WeightTotal = 1 << 16
	// MaxBetaBP bounds the budget rate, in basis points of default-draw
	// bytes (module range 0-12 %).
	MaxBetaBP = 1200
	// MinLimit and MaxLimit bound table limits.
	MinLimit = 96
	MaxLimit = cuventransport.MaxDatagramSize
)

// Unit is what a table's sizes measure.
type Unit uint8

const (
	// UnitEnvelope sizes version 3 envelopes (U1).
	UnitEnvelope Unit = 0
	// UnitPacket sizes QUIC packets (U5, DESIGN14 patch 11).
	UnitPacket Unit = 1
)

// Row is the output distribution for one default draw: Sizes ascending,
// Weights positive and summing to WeightTotal.
type Row struct {
	Draw    int
	Sizes   []int
	Weights []uint32
}

// Table is the channel for one limit and unit.
type Table struct {
	Limit int
	Unit  Unit
	Rows  []Row // ascending Draw
}

// File is a decoded channel file (`channel.cvch`).
type File struct {
	// BetaBP is the budget rate: padding above the draw is earned at
	// BetaBP/10000 of default-draw bytes.
	BetaBP int
	Tables []Table // ascending (Unit, Limit)
}

var magic = [4]byte{'C', 'V', 'C', 'H'}

// formatVersion is the file version this package reads and writes.
const formatVersion = 1

// DrawClasses returns the bucket values at or below limit: the draws a table
// may have rows for.
func DrawClasses(limit int) []int {
	var out []int
	for _, b := range cuventransport.WireBuckets() {
		if b <= limit {
			out = append(out, b)
		}
	}
	return out
}

// Alphabet returns the sizes a table for limit may output: every bucket value
// at or below limit, every multiple of Step from the smallest bucket up to
// limit, and limit.
func Alphabet(limit int) []int {
	classes := DrawClasses(limit)
	if len(classes) == 0 {
		return nil
	}
	out := append([]int(nil), classes...)
	for w := (classes[0] + Step - 1) / Step * Step; w <= limit; w += Step {
		out = append(out, w)
	}
	out = append(out, limit)
	slices.Sort(out)
	return slices.Compact(out)
}

func inAlphabet(w, limit int) bool {
	if w == limit || (w%Step == 0 && w >= 96 && w <= limit) {
		return true
	}
	return slices.Contains(DrawClasses(limit), w)
}

// Validate checks every structural bound; any file that passes it keeps the
// channel's guarantee.
func (f *File) Validate() error {
	if f.BetaBP < 0 || f.BetaBP > MaxBetaBP {
		return fmt.Errorf("channel: beta %d bp outside [0, %d]", f.BetaBP, MaxBetaBP)
	}
	if len(f.Tables) == 0 || len(f.Tables) > MaxTables {
		return fmt.Errorf("channel: %d tables", len(f.Tables))
	}
	for i, t := range f.Tables {
		if t.Unit > UnitPacket {
			return fmt.Errorf("channel: table %d unit %d", i, t.Unit)
		}
		if t.Limit < MinLimit || t.Limit > MaxLimit {
			return fmt.Errorf("channel: table %d limit %d", i, t.Limit)
		}
		if i > 0 {
			p := f.Tables[i-1]
			if p.Unit > t.Unit || (p.Unit == t.Unit && p.Limit >= t.Limit) {
				return errors.New("channel: tables not in ascending (unit, limit) order")
			}
		}
		if len(t.Rows) == 0 || len(t.Rows) > MaxRows {
			return fmt.Errorf("channel: table %d has %d rows", i, len(t.Rows))
		}
		classes := DrawClasses(t.Limit)
		for j, r := range t.Rows {
			if !slices.Contains(classes, r.Draw) {
				return fmt.Errorf("channel: limit %d row for %d, not a bucket value at or below it", t.Limit, r.Draw)
			}
			if j > 0 && t.Rows[j-1].Draw >= r.Draw {
				return errors.New("channel: rows not ascending")
			}
			if len(r.Sizes) == 0 || len(r.Sizes) != len(r.Weights) || len(r.Sizes) > 1<<12 {
				return fmt.Errorf("channel: limit %d row %d has %d sizes, %d weights", t.Limit, r.Draw, len(r.Sizes), len(r.Weights))
			}
			var sum uint64
			for k, w := range r.Sizes {
				if w < r.Draw || w > t.Limit || !inAlphabet(w, t.Limit) {
					return fmt.Errorf("channel: limit %d row %d outputs %d", t.Limit, r.Draw, w)
				}
				if k > 0 && r.Sizes[k-1] >= w {
					return errors.New("channel: sizes not ascending")
				}
				if r.Weights[k] == 0 || r.Weights[k] > WeightTotal {
					return fmt.Errorf("channel: limit %d row %d weight %d", t.Limit, r.Draw, r.Weights[k])
				}
				sum += uint64(r.Weights[k])
			}
			if sum != WeightTotal {
				return fmt.Errorf("channel: limit %d row %d weights sum to %d", t.Limit, r.Draw, sum)
			}
		}
	}
	return nil
}

// Encode returns the canonical encoding: magic, version, beta (u16), table
// count (u8); per table limit (u16), unit (u8), row count (u8); per row draw
// (u16), size count (u16), then size (u16) and weight-1 (u16) pairs; then
// the SHA-256 of everything before it. Integers are big-endian.
func (f *File) Encode() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.Write(magic[:])
	b.WriteByte(formatVersion)
	u16 := func(v int) { b.Write(binary.BigEndian.AppendUint16(nil, uint16(v))) }
	u16(f.BetaBP)
	b.WriteByte(byte(len(f.Tables)))
	for _, t := range f.Tables {
		u16(t.Limit)
		b.WriteByte(byte(t.Unit))
		b.WriteByte(byte(len(t.Rows)))
		for _, r := range t.Rows {
			u16(r.Draw)
			u16(len(r.Sizes))
			for k, w := range r.Sizes {
				u16(w)
				u16(int(r.Weights[k] - 1))
			}
		}
	}
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:])
	if b.Len() > MaxFileSize {
		return nil, fmt.Errorf("channel: encoding is %d bytes, cap %d", b.Len(), MaxFileSize)
	}
	return b.Bytes(), nil
}

var errFormat = errors.New("channel: malformed file")

// Parse decodes and validates a channel file. It accepts only the canonical
// encoding: the input must re-encode to the same bytes.
func Parse(data []byte) (*File, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("channel: file is %d bytes, cap %d", len(data), MaxFileSize)
	}
	if len(data) < len(magic)+1+2+1+sha256.Size || !bytes.Equal(data[:4], magic[:]) {
		return nil, errFormat
	}
	body, digest := data[:len(data)-sha256.Size], data[len(data)-sha256.Size:]
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:], digest) {
		return nil, errors.New("channel: digest mismatch")
	}
	if body[4] != formatVersion {
		return nil, fmt.Errorf("channel: version %d", body[4])
	}
	r := reader{b: body[5:]}
	f := &File{BetaBP: r.u16()}
	n := r.u8()
	if n > MaxTables {
		return nil, fmt.Errorf("channel: %d tables", n)
	}
	for range n {
		t := Table{Limit: r.u16(), Unit: Unit(r.u8())}
		rows := r.u8()
		if rows > MaxRows {
			return nil, fmt.Errorf("channel: %d rows", rows)
		}
		for range rows {
			row := Row{Draw: r.u16()}
			k := r.u16()
			if k > 1<<12 || r.short(4*k) {
				return nil, errFormat
			}
			row.Sizes = make([]int, k)
			row.Weights = make([]uint32, k)
			for i := range k {
				row.Sizes[i] = r.u16()
				row.Weights[i] = uint32(r.u16()) + 1
			}
			t.Rows = append(t.Rows, row)
		}
		f.Tables = append(f.Tables, t)
	}
	if r.bad || len(r.b) != 0 {
		return nil, errFormat
	}
	again, err := f.Encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, data) {
		return nil, errors.New("channel: not the canonical encoding")
	}
	return f, nil
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) short(n int) bool {
	if len(r.b) < n {
		r.bad = true
		r.b = nil
	}
	return r.bad
}

func (r *reader) u8() int {
	if r.short(1) {
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return int(v)
}

func (r *reader) u16() int {
	if r.short(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return int(v)
}

// Digest returns the SHA-256 that ends an encoded file: the table digest
// reported in stats and compared across architectures.
func Digest(encoded []byte) [sha256.Size]byte {
	var d [sha256.Size]byte
	if len(encoded) >= sha256.Size {
		copy(d[:], encoded[len(encoded)-sha256.Size:])
	}
	return d
}

//go:embed builtin.cvch
var builtinData []byte

//go:embed builtin_down.cvch
var builtinDownData []byte

// BuiltinDown returns the built-in downstream tables (DESIGN12-U6: the relay's
// channel, solved on the downstream lab prior) and their encoding.
func BuiltinDown() (*File, []byte, error) {
	f, err := Parse(builtinDownData)
	return f, builtinDownData, err
}

// Builtin returns the built-in tables (solved by cuven-shaper-train -solve on
// the synthetic lab prior) and their encoding.
func Builtin() (*File, []byte, error) {
	f, err := Parse(builtinData)
	return f, builtinData, err
}
