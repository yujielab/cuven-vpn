package modules

// KTX ruleset deltas (DESIGN13 §3.12, D13-KTX). A large module, tracker-core above all, changes a few entries per
// release; a delta against the built-in version it extends carries those few KB through the keychain instead of the
// whole package. Two layers:
//
//   - CVDL1, a byte delta: COPY ranges of a base and ADD literal bytes, named by the SHA-256 of the base and of the
//     result. ApplyDelta checks the base digest, every range, an operation cap and an output cap before it allocates,
//     and the result digest after.
//   - CVPD1, a package delta: a CVDL1 delta from the built-in payload of a module (its files, length-prefixed) to the
//     package in its raw form (the package's manifest and cases as JSON, then the files as raw bytes, no base64).
//     Applying it rebuilds the package with EncodePackage and checks the container's SHA-256 written in the delta.
//     The registry then verifies the container against the signed index exactly as if it had arrived whole, so a
//     delta can never make the extension accept bytes the owner did not sign.
//
// The raw form exists because a delta over base64 is useless: inserting n bytes shifts every later base64 group
// unless n is a multiple of 3.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"sync"
	"unicode/utf8"
)

// Limits of deltas.
const (
	// MaxDeltaOps bounds the operations of one delta.
	MaxDeltaOps = 1 << 16
	// MaxDeltaOutput bounds what one delta can produce: a package in raw form, at most MaxPackageSize.
	MaxDeltaOutput = MaxPackageSize

	deltaMagic        = "CVDL\x01"
	packageDeltaMagic = "CVPD\x01"
	opCopy            = 0x01
	opAdd             = 0x02
	deltaBlock        = 16
)

// ErrDelta is the refusal of a delta that does not apply: a wrong base, a range outside it, too many operations,
// a result of the wrong size or digest.
var ErrDelta = &Error{"format", "增量更新无法应用"}

// ApplyDelta applies a CVDL1 delta to base and returns the result. It refuses a delta for another base, one whose
// result would exceed maxOut bytes, one with more than MaxDeltaOps operations, a range outside base, and a result
// whose length or SHA-256 differs from the delta's header. It allocates the result once, after the header passed.
func ApplyDelta(base, delta []byte, maxOut int) ([]byte, error) {
	d := deltaReader{data: delta}
	if !d.magic(deltaMagic) {
		return nil, ErrDelta.with("格式")
	}
	baseSum, okBase := d.digest()
	size, okSize := d.uvarint()
	want, okWant := d.digest()
	if !okBase || !okSize || !okWant {
		return nil, ErrDelta.with("格式")
	}
	if sha256.Sum256(base) != baseSum {
		return nil, ErrDelta.with("基础版本不符")
	}
	if maxOut < 0 || maxOut > MaxDeltaOutput {
		maxOut = MaxDeltaOutput
	}
	if size > uint64(maxOut) {
		return nil, ErrTooLarge.with("增量更新")
	}
	// A dry run first: every range and the total, before the result is allocated.
	for pass := 0; pass < 2; pass++ {
		var out []byte
		if pass == 1 {
			out = make([]byte, 0, size)
		}
		ops := 0
		var total uint64
		r := d
		for r.more() {
			ops++
			if ops > MaxDeltaOps {
				return nil, ErrDelta.with("操作过多")
			}
			op, _ := r.byte()
			switch op {
			case opCopy:
				off, ok1 := r.uvarint()
				n, ok2 := r.uvarint()
				if !ok1 || !ok2 || n == 0 || off > uint64(len(base)) || n > uint64(len(base))-off {
					return nil, ErrDelta.with("范围")
				}
				total += n
				if total > size {
					return nil, ErrDelta.with("长度")
				}
				if out != nil {
					out = append(out, base[off:off+n]...)
				}
			case opAdd:
				n, ok := r.uvarint()
				if !ok || n == 0 || n > uint64(len(r.data)-r.pos) {
					return nil, ErrDelta.with("格式")
				}
				total += n
				if total > size {
					return nil, ErrDelta.with("长度")
				}
				lit := r.data[r.pos : r.pos+int(n)]
				r.pos += int(n)
				if out != nil {
					out = append(out, lit...)
				}
			default:
				return nil, ErrDelta.with("格式")
			}
		}
		if total != size {
			return nil, ErrDelta.with("长度")
		}
		if out != nil {
			if sha256.Sum256(out) != want {
				return nil, ErrHash.with("增量更新的结果")
			}
			return out, nil
		}
	}
	panic("unreachable")
}

// MakeDelta returns a CVDL1 delta that turns base into target. It matches blocks of base anywhere in target with a
// rolling hash and extends every match both ways, so moved, inserted and deleted runs cost a few bytes each. The
// delta is never larger than target plus a small header.
func MakeDelta(base, target []byte) []byte {
	var out bytes.Buffer
	out.WriteString(deltaMagic)
	baseSum, targetSum := sha256.Sum256(base), sha256.Sum256(target)
	out.Write(baseSum[:])
	writeUvarint(&out, uint64(len(target)))
	out.Write(targetSum[:])

	// Index every block of base by its hash; the first offset wins.
	index := map[uint64]int{}
	for off := 0; off+deltaBlock <= len(base); off += deltaBlock {
		h := blockHash(base[off : off+deltaBlock])
		if _, seen := index[h]; !seen {
			index[h] = off
		}
	}
	ops, literal := 0, 0 // ops emitted; start of the pending literal run in target
	emitAdd := func(end int) {
		for literal < end {
			n := end - literal
			out.WriteByte(opAdd)
			writeUvarint(&out, uint64(n))
			out.Write(target[literal:end])
			literal = end
			ops++
		}
	}
	pos := 0
	var h uint64
	if len(target) >= deltaBlock {
		h = blockHash(target[:deltaBlock])
	}
	for pos+deltaBlock <= len(target) {
		if off, ok := index[h]; ok && bytes.Equal(base[off:off+deltaBlock], target[pos:pos+deltaBlock]) && ops < MaxDeltaOps-2 {
			// Extend backwards into the pending literal and forwards as far as the bytes agree.
			start, bstart := pos, off
			for start > literal && bstart > 0 && target[start-1] == base[bstart-1] {
				start--
				bstart--
			}
			end, bend := pos+deltaBlock, off+deltaBlock
			for end < len(target) && bend < len(base) && target[end] == base[bend] {
				end++
				bend++
			}
			emitAdd(start)
			out.WriteByte(opCopy)
			writeUvarint(&out, uint64(bstart))
			writeUvarint(&out, uint64(end-start))
			ops++
			literal, pos = end, end
			if pos+deltaBlock <= len(target) {
				h = blockHash(target[pos : pos+deltaBlock])
			}
			continue
		}
		if pos+deltaBlock < len(target) {
			h = rollHash(h, target[pos], target[pos+deltaBlock])
		}
		pos++
	}
	emitAdd(len(target))
	return out.Bytes()
}

// A polynomial rolling hash over deltaBlock bytes, modulo 2^64.
const hashMul = 1099511628211

var hashTop = func() uint64 {
	p := uint64(1)
	for i := 0; i < deltaBlock-1; i++ {
		p *= hashMul
	}
	return p
}()

func blockHash(b []byte) uint64 {
	var h uint64
	for _, c := range b {
		h = h*hashMul + uint64(c) + 1
	}
	return h
}

func rollHash(h uint64, out, in byte) uint64 {
	return (h-(uint64(out)+1)*hashTop)*hashMul + uint64(in) + 1
}

func writeUvarint(b *bytes.Buffer, v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	b.Write(tmp[:binary.PutUvarint(tmp[:], v)])
}

// deltaReader reads the fields of deltas and containers without copying.
type deltaReader struct {
	data []byte
	pos  int
}

func (r *deltaReader) more() bool { return r.pos < len(r.data) }

func (r *deltaReader) magic(m string) bool {
	if len(r.data)-r.pos < len(m) || string(r.data[r.pos:r.pos+len(m)]) != m {
		return false
	}
	r.pos += len(m)
	return true
}

func (r *deltaReader) byte() (byte, bool) {
	if r.pos >= len(r.data) {
		return 0, false
	}
	r.pos++
	return r.data[r.pos-1], true
}

func (r *deltaReader) uvarint() (uint64, bool) {
	v, n := binary.Uvarint(r.data[r.pos:])
	if n <= 0 {
		return 0, false
	}
	r.pos += n
	return v, true
}

func (r *deltaReader) digest() ([32]byte, bool) {
	var d [32]byte
	if len(r.data)-r.pos < 32 {
		return d, false
	}
	copy(d[:], r.data[r.pos:])
	r.pos += 32
	return d, true
}

// bytes reads a uvarint length and that many bytes, at most limit.
func (r *deltaReader) bytes(limit int) ([]byte, bool) {
	n, ok := r.uvarint()
	if !ok || n > uint64(limit) || n > uint64(len(r.data)-r.pos) {
		return nil, false
	}
	b := r.data[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return b, true
}

// Delta bases: the built-in payload files of the modules that accept package deltas, by module id. A ruleset's kind
// file registers its built-in files from init with registerDeltaBase; the files are read only when a delta for
// that module is made or applied.
var (
	deltaBasesMu sync.Mutex
	deltaBases   = map[string]func() map[string][]byte{}
)

// registerDeltaBase lets packages of module id travel as deltas against files, its built-in payload files.
func registerDeltaBase(id string, files func() map[string][]byte) {
	deltaBasesMu.Lock()
	defer deltaBasesMu.Unlock()
	if _, ok := slots[id]; !ok {
		panic("modules: delta base for an id without a slot: " + id)
	}
	deltaBases[id] = files
}

func deltaBase(id string) ([]byte, bool) {
	deltaBasesMu.Lock()
	files := deltaBases[id]
	deltaBasesMu.Unlock()
	if files == nil {
		return nil, false
	}
	return baseForm(files()), true
}

// baseForm is the byte string a package delta starts from: the files sorted by name, each as a uvarint-prefixed
// name and a uvarint-prefixed body.
func baseForm(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, name := range names {
		writeUvarint(&b, uint64(len(name)))
		b.WriteString(name)
		writeUvarint(&b, uint64(len(files[name])))
		b.Write(files[name])
	}
	return b.Bytes()
}

// A package's raw form (rawForm) is, in order: the module id (uvarint-prefixed, at most 32 bytes), the manifest's
// scalar fields as JSON (rawManifest, uvarint-prefixed, at most maxRawManifest bytes), the proofs as a JSON array
// (uvarint-prefixed), the files' names and sizes in binary (a uvarint count, then for each a uvarint-prefixed name
// and a uvarint size), the cases as a JSON array (uvarint-prefixed), then the files' bytes in order. A decoder admits
// the module from the id alone, decodes nothing that can repeat before it, and decodes the two arrays one element
// at a time against count limits (decodeArray): an element costs a struct however few bytes it takes.
type rawManifest struct {
	Version int64  `json:"version"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	Notes   string `json:"notes"`
	Bounds  int    `json:"bounds"`
}

// maxRawManifest bounds rawManifest's JSON: maxTitle and maxNotes runes, escaped, and the rest.
const maxRawManifest = 16 << 10

// rawForm returns a package's raw form.
func rawForm(p *Package) ([]byte, error) {
	m := p.Manifest
	manifest, err := json.Marshal(rawManifest{Version: m.Version, Title: m.Title, Kind: m.Kind, Notes: m.Notes, Bounds: m.Bounds})
	if err != nil {
		return nil, err
	}
	proofs, cases, err := rawArrays(p)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, part := range [][]byte{[]byte(m.ID), manifest, proofs} {
		writeUvarint(&b, uint64(len(part)))
		b.Write(part)
	}
	writeUvarint(&b, uint64(len(p.Files)))
	for _, f := range p.Files {
		writeUvarint(&b, uint64(len(f.Name)))
		b.WriteString(f.Name)
		writeUvarint(&b, uint64(len(f.Data)))
	}
	writeUvarint(&b, uint64(len(cases)))
	b.Write(cases)
	for _, f := range p.Files {
		b.Write(f.Data)
	}
	return b.Bytes(), nil
}

// rawArrays returns the proofs and cases JSON of p's raw form.
func rawArrays(p *Package) ([]byte, []byte, error) {
	proofs, err := json.Marshal(append([]Proof{}, p.Manifest.Proofs...))
	if err != nil {
		return nil, nil, err
	}
	cases, err := json.Marshal(append([]Case{}, p.Cases...))
	return proofs, cases, err
}

// Per-element byte caps of a raw form's arrays, checked before an element is decoded: a case's name and input at
// their rune limits, every rune escaped (6 bytes), plus its other fields; a proof's four short strings.
const (
	maxCaseBytes  = (maxCaseName+maxCaseInput)*6 + 1024
	maxProofBytes = 1024
)

// maxRawHeader bounds a raw form beyond its payload: its manifest, proofs, file names and up to maxCases cases.
const maxRawHeader = 1 << 20

// payloadLimit is the most payload a package of module id may carry: its extension transfer limit
// (definition.transferBytes: the cap Package.check enforces, or every head's cap for a multi-head module) for a
// module the extension uses, MaxPackageSize otherwise.
func payloadLimit(id string) int {
	if def, ok := definitions[id]; ok && def.transferBytes() > 0 {
		return def.transferBytes()
	}
	return MaxPackageSize
}

// rebuildLimits bound a rebuild from a raw form or a package delta, before anything is allocated: payload is the
// most payload bytes (the module's payloadLimit applies too), header the most raw-header bytes, and admit, when not
// nil, sees the module id first and may refuse it before any case is decoded or any payload copied.
type rebuildLimits struct {
	payload int
	header  int
	// arrays is the most bytes of proofs and cases JSON together: decoded and re-encoded, they cost many times
	// their size, so a container gives them a small budget of their own (maxContainerArrays).
	arrays int
	admit  func(id string) error
}

// rebuilt is a package rebuilt from a raw form: its module, its container (EncodePackage's bytes), its payload size
// (the sum of its files) and the size of its raw form beyond the payload (the header and its length prefix).
type rebuilt struct {
	id        string
	container []byte
	payload   int
	overhead  int
	arrays    int // the bytes of proofs and cases JSON read (decoded or not)
}

// fromRawForm rebuilds a package container from its raw form. Before building anything it admits the module from
// its id (lim.admit) and refuses a header above lim.header and a payload above the module's limit or lim.payload;
// the package then passes Package.check (module caps included), so no caller parses it again before verification.
// The container is written once, at its exact size (encodePackageSized).
func fromRawForm(raw []byte, lim rebuildLimits) (rebuilt, error) {
	refuse := ErrFormat.with("模块包")
	header := min(lim.header, maxRawHeader)
	r := deltaReader{data: raw}
	part := func(limit int) ([]byte, bool) {
		if left := header - r.pos; left < limit {
			limit = left
		}
		if limit < 0 {
			return nil, false
		}
		return r.bytes(limit)
	}
	idBytes, ok := part(32)
	if !ok || !idPattern.Match(idBytes) {
		return rebuilt{}, refuse
	}
	out := rebuilt{id: string(idBytes)}
	if lim.admit != nil {
		if err := lim.admit(out.id); err != nil {
			out.overhead = r.pos
			return out, err
		}
	}
	def, known := definitions[out.id]
	if !known {
		return out, ErrUnknownModule.with(out.id)
	}
	manifestBytes, ok := part(maxRawManifest)
	if !ok {
		return out, refuse
	}
	// rawForm writes json.Marshal's output, always valid UTF-8; anything else would be re-encoded larger (U+FFFD).
	if !utf8.Valid(manifestBytes) {
		return out, refuse
	}
	var m rawManifest
	if err := decodeStrict(manifestBytes, &m); err != nil {
		return out, refuse
	}
	proofBytes, ok := part(header)
	if !ok {
		return out, refuse
	}
	count, ok := r.uvarint()
	if !ok || count > maxPackageFiles {
		return out, refuse
	}
	type sized struct {
		name string
		size int
	}
	files := make([]sized, 0, count)
	for i := uint64(0); i < count; i++ {
		name, ok1 := part(64)
		size, ok2 := r.uvarint()
		if !ok1 || !ok2 || size > uint64(len(r.data)) {
			return out, refuse
		}
		files = append(files, sized{string(name), int(size)})
		out.payload += int(size)
	}
	casesBytes, ok := part(header)
	if !ok || r.pos > header {
		return out, refuse
	}
	out.overhead = r.pos
	out.arrays = len(proofBytes) + len(casesBytes)
	if out.arrays > lim.arrays {
		return out, ErrTooLarge.with("模块包的用例")
	}
	if !utf8.Valid(proofBytes) || !utf8.Valid(casesBytes) {
		return out, refuse
	}
	if out.payload > len(r.data)-r.pos {
		return out, refuse
	}
	if out.payload > payloadLimit(out.id) || out.payload > lim.payload {
		return out, ErrTooLarge.with("隧道扩展的模块上限")
	}
	proofs, err := decodeArray[Proof](proofBytes, maxPackageFiles*len(def.proofs), maxProofBytes)
	if err != nil {
		return out, err
	}
	cases, err := decodeArray[Case](casesBytes, maxCases, maxCaseBytes)
	if err != nil {
		return out, err
	}
	manifest := Manifest{ID: out.id, Version: m.Version, Title: m.Title, Kind: m.Kind, Notes: m.Notes, Bounds: m.Bounds}
	if len(proofs) > 0 {
		manifest.Proofs = proofs
	}
	p := &Package{Format: PackageFormat, V: PackageVersion, Manifest: manifest, Cases: cases}
	for _, f := range files {
		data := r.data[r.pos : r.pos+f.size : r.pos+f.size]
		r.pos += f.size
		p.Files = append(p.Files, File{Name: f.name, SHA256: sha256Hex(data), Data: data})
	}
	if r.more() {
		return out, refuse
	}
	if err := p.check(); err != nil {
		return out, err
	}
	container, err := encodePackageSized(p)
	out.container = container
	return out, err
}

// decodeArray decodes a JSON array one element at a time, refusing the (limit+1)th before it is decoded, and any
// element whose bytes exceed elemCap before it is decoded: an element costs a struct however few bytes it takes
// ("{}"), and its strings what they hold, so both the count and each element's size bound what it allocates.
func decodeArray[T any](data []byte, limit, elemCap int) ([]T, error) {
	refuse := ErrFormat.with("模块包")
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, refuse
	}
	out := []T{}
	for d.More() {
		if len(out) == limit {
			return nil, ErrFormat.with("模块包的条目过多")
		}
		if n, ok := valueSpan(data, int(d.InputOffset()), elemCap); !ok || n > elemCap {
			return nil, ErrFormat.with("模块包的条目过大")
		}
		var v T
		if err := d.Decode(&v); err != nil {
			return nil, refuse
		}
		out = append(out, v)
	}
	if t, err := d.Token(); err != nil || t != json.Delim(']') {
		return nil, refuse
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, refuse
	}
	return out, nil
}

// valueSpan returns the length of the JSON value that starts at or after i (past whitespace and a separating
// comma), scanning at most limit+1 of its bytes and allocating nothing; ok is false when the data ends first. It
// only measures: the decoder still validates.
func valueSpan(data []byte, i, limit int) (int, bool) {
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r' || data[i] == ',') {
		i++
	}
	start, depth, inString := i, 0, false
	for ; i < len(data); i++ {
		if i-start > limit {
			return i - start, true
		}
		c := data[i]
		switch {
		case inString:
			if c == '\\' {
				i++
			} else if c == '"' {
				inString = false
				if depth == 0 {
					return i + 1 - start, true
				}
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			if depth == 0 {
				return i - start, true // the end of a scalar, at the enclosing array's ']'
			}
			depth--
			if depth == 0 {
				return i + 1 - start, true
			}
		case depth == 0 && (c == ',' || c == ' ' || c == '\t' || c == '\n' || c == '\r'):
			return i - start, true
		}
	}
	return i - start, i > start
}

// dataNull is how encodeJSON writes a nil []byte field "data"; no other key of a package is "data", and a string
// value cannot hold an unescaped quote, so each occurrence is one file's data, in order.
var dataNull = []byte(`"data": null`)

// encodePackageSized returns EncodePackage's bytes for p, written once into a buffer of exactly their size: the
// package is encoded without the files' bytes, and each file's base64 is put in its place. A large payload is thus
// never held in a growing buffer or indented twice (DESIGN13 §3.12, the import's peak).
func encodePackageSized(p *Package) ([]byte, error) {
	stub := *p
	stub.Files = make([]File, len(p.Files))
	size := 0
	for i, f := range p.Files {
		stub.Files[i] = File{Name: f.Name, SHA256: f.SHA256}
		size += base64.StdEncoding.EncodedLen(len(f.Data)) + 2 - len("null")
	}
	skeleton, err := encodeJSON(&stub)
	if err != nil {
		return nil, err
	}
	size += len(skeleton)
	if size > MaxPackageSize {
		return nil, ErrTooLarge.with("模块包")
	}
	out := make([]byte, 0, size)
	rest := skeleton
	for _, f := range p.Files {
		at := bytes.Index(rest, dataNull)
		if at < 0 {
			return nil, ErrFormat.with("模块包")
		}
		out = append(out, rest[:at+len(dataNull)-len("null")]...)
		out = append(out, '"')
		out = base64.StdEncoding.AppendEncode(out, f.Data)
		out = append(out, '"')
		rest = rest[at+len(dataNull):]
	}
	if bytes.Contains(rest, dataNull) {
		return nil, ErrFormat.with("模块包")
	}
	return append(out, rest...), nil
}

// errNotCanonical: the package is not in EncodePackage's layout, so its raw form does not rebuild the same bytes.
var errNotCanonical = errors.New("modules: package is not in the stable layout")

// packageRaw returns the raw form of an encoded package, checking that it rebuilds the same bytes.
func packageRaw(container []byte) (*Package, []byte, error) {
	p, err := ParsePackage(container)
	if err != nil {
		return nil, nil, err
	}
	raw, err := rawForm(p)
	if err != nil {
		return nil, nil, err
	}
	again, err := fromRawForm(raw, rebuildLimits{payload: MaxPackageSize, header: maxRawHeader, arrays: maxRawHeader})
	if err != nil || !bytes.Equal(again.container, container) {
		return nil, nil, errNotCanonical
	}
	return p, raw, nil
}

// MakePackageDelta returns a CVPD1 delta that rebuilds the encoded package container from its module's built-in
// payload. It fails for a module that registered no delta base and for a package not in EncodePackage's layout.
// The maintainer tool publishes these; the app also uses them inside the KTX container.
func MakePackageDelta(container []byte) ([]byte, error) {
	p, raw, err := packageRaw(container)
	if err != nil {
		return nil, err
	}
	base, ok := deltaBase(p.Manifest.ID)
	if !ok {
		return nil, ErrDelta.with("这个模块不支持增量更新")
	}
	var b bytes.Buffer
	b.WriteString(packageDeltaMagic)
	writeUvarint(&b, uint64(len(p.Manifest.ID)))
	b.WriteString(p.Manifest.ID)
	sum := sha256.Sum256(container)
	b.Write(sum[:])
	b.Write(MakeDelta(base, raw))
	return b.Bytes(), nil
}

// ApplyPackageDelta rebuilds an encoded package from a CVPD1 delta and its module's built-in payload, and checks
// the result against the container digest the delta names. It returns the module id with the package. The caller
// still verifies the package against a signed index. The result's payload is bounded by the module's extension cap.
func ApplyPackageDelta(delta []byte) (string, []byte, error) {
	out, err := applyPackageDelta(delta, rebuildLimits{payload: MaxPackageSize, header: maxRawHeader, arrays: maxRawHeader})
	return out.id, out.container, err
}

// applyPackageDelta is ApplyPackageDelta within lim: the module is admitted from the delta's own id before
// anything is applied, and the delta may not produce more than the module's cap or lim.payload bytes of payload,
// nor more than lim.header bytes of header, checked before the result is allocated. The rebuilt package must be of
// the module the delta names.
func applyPackageDelta(delta []byte, lim rebuildLimits) (rebuilt, error) {
	r := deltaReader{data: delta}
	if !r.magic(packageDeltaMagic) {
		return rebuilt{}, ErrDelta.with("格式")
	}
	idBytes, ok := r.bytes(32)
	if !ok {
		return rebuilt{}, ErrDelta.with("格式")
	}
	id := string(idBytes)
	want, ok := r.digest()
	if !ok {
		return rebuilt{id: id}, ErrDelta.with("格式")
	}
	if lim.admit != nil {
		if err := lim.admit(id); err != nil {
			return rebuilt{id: id}, err
		}
	}
	base, ok := deltaBase(id)
	if !ok {
		return rebuilt{id: id}, ErrDelta.with("这个模块不支持增量更新")
	}
	limit := min(payloadLimit(id), lim.payload)
	raw, err := ApplyDelta(base, r.data[r.pos:], min(limit+min(lim.header, maxRawHeader), MaxDeltaOutput))
	if err != nil {
		return rebuilt{id: id}, err
	}
	// The rebuilt package must be of the module the delta names, refused from its head before any other work.
	same := func(got string) error {
		if got != id {
			return ErrDelta.with("增量更新的模块不符")
		}
		return nil
	}
	out, err := fromRawForm(raw, rebuildLimits{payload: limit, header: lim.header, arrays: lim.arrays, admit: same})
	if err != nil {
		return rebuilt{id: id, overhead: out.overhead, payload: out.payload, arrays: out.arrays}, err
	}
	if sha256.Sum256(out.container) != want {
		return rebuilt{id: id, overhead: out.overhead, payload: out.payload, arrays: out.arrays}, ErrHash.with("增量更新的结果")
	}
	return out, nil
}
