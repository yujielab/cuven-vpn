// Package tinynn is Cuven's integer neural-network runtime (DESIGN12 §3,
// ROADMAP16 decision 23): one file format (CVNN1), integer-only inference,
// load-time proofs and caps, for every learned artifact that runs on a
// device.
//
// A model is a stack of at most MaxLayers dense layers. Activations are int16
// in Q8 (256 = 1.0); a layer's weights are int16 scaled by 2^Shift and its
// biases int32 in the accumulator's scale (2^(Shift+8)); accumulators are
// int64 and fan-in is at most MaxFanIn, so no sum can overflow. The first
// layer may be sparse: its input is a set of at most MaxActive active row
// indices, each worth 1.0 (namefeat's hashed features). There is no floating
// point anywhere in inference, so every architecture computes the same bits.
//
// Loading a file (Load) checks, in order: the canonical encoding and its
// SHA-256, the structural caps of its site, the sign masks (a sign-constrained
// input's weights all carry its sign, and every output declared monotone is
// proven monotone in it by sign propagation), the interval bound proof (the
// outputs over the declared input box lie inside the declared output bounds),
// and the self-test vectors (bit-exact outputs). A model that fails any check
// is refused; nothing partial is ever used.
//
// The package imports only the standard library and nothing that does I/O
// (TestLeafImports), so the shield may link it.
package tinynn

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Format constants.
const (
	// One is 1.0 in Q8.
	One = 256
	// MaxLayers bounds the depth of any model.
	MaxLayers = 4
	// MaxFanIn bounds a layer's inputs: |acc| < 2^12 * 2^15 * 2^15 = 2^42.
	MaxFanIn = 4096
	// MaxWidth bounds a layer's outputs.
	MaxWidth = 256
	// MaxActive bounds the active rows of a sparse first layer.
	MaxActive = 64
	// MaxShift bounds a layer's weight scale exponent.
	MaxShift = 15
	// MinSelfTests is the fewest self-test vectors a file carries.
	MinSelfTests = 16
	// MaxSelfTests bounds them (the count is one byte).
	MaxSelfTests = 255
	// MaxMeta bounds the metadata (never read by inference).
	MaxMeta = 4096
	// MaxFileSize bounds any encoded file.
	MaxFileSize = 1 << 20
)

// Activation is a layer's output function. All are monotone non-decreasing,
// which the sign-propagation proof relies on.
type Activation uint8

const (
	Linear   Activation = 0
	ReLU     Activation = 1
	HardTanh Activation = 2 // clamp to [-One, One]
)

// Layer is one dense layer: Out rows of In weights (row-major), Out biases.
type Layer struct {
	In, Out    int
	Act        Activation
	Shift      uint8
	Weights    []int16 // Out x In
	Biases     []int32 // in units of 2^-(Shift+8)
	Sparse     bool    // first layer only: inputs are active row indices
	SignMask   []int8  // first layer only, optional: -1, 0 or +1 per input
	Monotone   []bool  // last layer only, optional: outputs proven monotone in the masked inputs
	MaxActive_ int     // sparse only: the most rows active at once (the IBP box)
}

// Box is the declared input box of a dense first layer, per input, in Q8.
type Box struct {
	Lo, Hi []int16
}

// SelfTest is one input with its exact expected outputs. Dense models use
// Dense; sparse models use Active.
type SelfTest struct {
	Dense  []int16
	Active []uint16
	Want   []int32
}

// Model is a decoded CVNN1 file.
type Model struct {
	Site   Site
	Schema uint16 // the feature schema the inputs follow (e.g. namefeat.Schema)
	Layers []Layer
	Box    Box     // dense first layer only
	OutLo  []int32 // declared output bounds, proven by IBP at load
	OutHi  []int32
	Tests  []SelfTest
	Meta   []byte // free-form metadata (seed, data hashes, licences, evaluation); never read by inference
}

var magic = [4]byte{'C', 'V', 'N', 'N'}

const formatVersion = 1

// Inputs returns the model's input count (rows, for a sparse first layer).
func (m *Model) Inputs() int { return m.Layers[0].In }

// Outputs returns the model's output count.
func (m *Model) Outputs() int { return m.Layers[len(m.Layers)-1].Out }

// Encode returns the canonical CVNN1 encoding (big-endian):
//
//	"CVNN" version:u8 site:u8 schema:u16 layers:u8
//	per layer: in:u16 out:u16 act:u8 shift:u8 flags:u8 (1 sparse, 2 mask, 4 monotone)
//	           [maxActive:u8] weights:i16[out*in] biases:i32[out] [mask:i8[in]] [monotone:u8[out]]
//	dense box: lo:i16[in] hi:i16[in]
//	outLo:i32[out] outHi:i32[out]
//	tests:u8, each: dense i16[in] | count:u8 rows:u16[count]; want:i32[out]
//	meta: len:u16 bytes
//	sha256 of everything above
//
// It validates the structure first (not the proofs or self-tests: Load runs
// those).
func (m *Model) Encode() ([]byte, error) {
	if err := m.validateStructure(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	w := writer{&b}
	b.Write(magic[:])
	b.WriteByte(formatVersion)
	b.WriteByte(byte(m.Site))
	w.u16(int(m.Schema))
	b.WriteByte(byte(len(m.Layers)))
	for _, l := range m.Layers {
		w.u16(l.In)
		w.u16(l.Out)
		b.WriteByte(byte(l.Act))
		b.WriteByte(l.Shift)
		var flags byte
		if l.Sparse {
			flags |= 1
		}
		if l.SignMask != nil {
			flags |= 2
		}
		if l.Monotone != nil {
			flags |= 4
		}
		b.WriteByte(flags)
		if l.Sparse {
			b.WriteByte(byte(l.MaxActive_))
		}
		for _, v := range l.Weights {
			w.u16(int(uint16(v)))
		}
		for _, v := range l.Biases {
			w.u32(uint32(v))
		}
		for _, v := range l.SignMask {
			b.WriteByte(byte(v))
		}
		for _, v := range l.Monotone {
			if v {
				b.WriteByte(1)
			} else {
				b.WriteByte(0)
			}
		}
	}
	if !m.Layers[0].Sparse {
		for i := range m.Box.Lo {
			w.u16(int(uint16(m.Box.Lo[i])))
		}
		for i := range m.Box.Hi {
			w.u16(int(uint16(m.Box.Hi[i])))
		}
	}
	for _, v := range m.OutLo {
		w.u32(uint32(v))
	}
	for _, v := range m.OutHi {
		w.u32(uint32(v))
	}
	b.WriteByte(byte(len(m.Tests)))
	for _, t := range m.Tests {
		if m.Layers[0].Sparse {
			b.WriteByte(byte(len(t.Active)))
			for _, r := range t.Active {
				w.u16(int(r))
			}
		} else {
			for _, v := range t.Dense {
				w.u16(int(uint16(v)))
			}
		}
		for _, v := range t.Want {
			w.u32(uint32(v))
		}
	}
	w.u16(len(m.Meta))
	b.Write(m.Meta)
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:])
	if b.Len() > m.Site.Caps().FileSize {
		return nil, fmt.Errorf("tinynn: %d bytes, site %s allows %d", b.Len(), m.Site, m.Site.Caps().FileSize)
	}
	return b.Bytes(), nil
}

type writer struct{ b *bytes.Buffer }

func (w writer) u16(v int)    { w.b.Write(binary.BigEndian.AppendUint16(nil, uint16(v))) }
func (w writer) u32(v uint32) { w.b.Write(binary.BigEndian.AppendUint32(nil, v)) }

var errFormat = errors.New("tinynn: malformed file")

// decode parses the encoding without running the proofs.
func decode(data []byte) (*Model, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("tinynn: file is %d bytes", len(data))
	}
	if len(data) < 9+sha256.Size || !bytes.Equal(data[:4], magic[:]) {
		return nil, errFormat
	}
	body, digest := data[:len(data)-sha256.Size], data[len(data)-sha256.Size:]
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:], digest) {
		return nil, errors.New("tinynn: digest mismatch")
	}
	if body[4] != formatVersion {
		return nil, fmt.Errorf("tinynn: version %d", body[4])
	}
	r := &reader{b: body[5:]}
	m := &Model{Site: Site(r.u8())}
	m.Schema = uint16(r.u16())
	n := r.u8()
	if n < 1 || n > MaxLayers {
		return nil, fmt.Errorf("tinynn: %d layers", n)
	}
	for i := range n {
		l := Layer{In: r.u16(), Out: r.u16(), Act: Activation(r.u8()), Shift: uint8(r.u8())}
		flags := r.u8()
		if flags&^7 != 0 || l.In < 1 || l.In > MaxFanIn || l.Out < 1 || l.Out > MaxWidth {
			return nil, errFormat
		}
		l.Sparse = flags&1 != 0
		if l.Sparse {
			l.MaxActive_ = r.u8()
		}
		if r.short(2*l.In*l.Out + 4*l.Out) {
			return nil, errFormat
		}
		l.Weights = make([]int16, l.In*l.Out)
		for k := range l.Weights {
			l.Weights[k] = int16(uint16(r.u16()))
		}
		l.Biases = make([]int32, l.Out)
		for k := range l.Biases {
			l.Biases[k] = int32(r.u32())
		}
		if flags&2 != 0 {
			l.SignMask = make([]int8, l.In)
			for k := range l.SignMask {
				l.SignMask[k] = int8(uint8(r.u8()))
			}
		}
		if flags&4 != 0 {
			l.Monotone = make([]bool, l.Out)
			for k := range l.Monotone {
				switch r.u8() {
				case 0:
				case 1:
					l.Monotone[k] = true
				default:
					return nil, errFormat
				}
			}
		}
		_ = i
		m.Layers = append(m.Layers, l)
		if r.bad {
			return nil, errFormat
		}
	}
	in, out := m.Layers[0].In, m.Layers[n-1].Out
	if !m.Layers[0].Sparse {
		if r.short(4 * in) {
			return nil, errFormat
		}
		m.Box.Lo, m.Box.Hi = make([]int16, in), make([]int16, in)
		for k := range in {
			m.Box.Lo[k] = int16(uint16(r.u16()))
		}
		for k := range in {
			m.Box.Hi[k] = int16(uint16(r.u16()))
		}
	}
	if r.short(8 * out) {
		return nil, errFormat
	}
	m.OutLo, m.OutHi = make([]int32, out), make([]int32, out)
	for k := range out {
		m.OutLo[k] = int32(r.u32())
	}
	for k := range out {
		m.OutHi[k] = int32(r.u32())
	}
	tests := r.u8()
	for range tests {
		var t SelfTest
		if m.Layers[0].Sparse {
			c := r.u8()
			if c > MaxActive || r.short(2*c) {
				return nil, errFormat
			}
			t.Active = make([]uint16, c)
			for k := range t.Active {
				t.Active[k] = uint16(r.u16())
			}
		} else {
			if r.short(2 * in) {
				return nil, errFormat
			}
			t.Dense = make([]int16, in)
			for k := range t.Dense {
				t.Dense[k] = int16(uint16(r.u16()))
			}
		}
		if r.short(4 * out) {
			return nil, errFormat
		}
		t.Want = make([]int32, out)
		for k := range t.Want {
			t.Want[k] = int32(r.u32())
		}
		m.Tests = append(m.Tests, t)
	}
	ml := r.u16()
	if ml > MaxMeta || r.short(ml) {
		return nil, errFormat
	}
	m.Meta = append([]byte(nil), r.b[:ml]...)
	r.b = r.b[ml:]
	if r.bad || len(r.b) != 0 {
		return nil, errFormat
	}
	return m, nil
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) short(n int) bool {
	if n < 0 || len(r.b) < n {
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

func (r *reader) u32() uint32 {
	if r.short(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

// Digest returns the SHA-256 that ends an encoded file.
func Digest(encoded []byte) [sha256.Size]byte {
	var d [sha256.Size]byte
	if len(encoded) >= sha256.Size {
		copy(d[:], encoded[len(encoded)-sha256.Size:])
	}
	return d
}
