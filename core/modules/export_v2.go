package modules

// KTX, the module transfer to the tunnel extension (DESIGN13 §3.12, ROADMAP16 decision 28, D13-KTX).
//
// The v1 export is one JSON blob of base64 packages written as one keychain item. KTX replaces it with:
//
//   - CVMX2, a binary container: a small header, then one DEFLATE stream of length-prefixed indexes, signatures,
//     packages and the app's last accepted index with its signature (the head, N8a). A package travels in its raw form (files as raw bytes, no base64), as a delta against its module's
//     built-in payload when the module registered one (delta.go; none does yet: tracker-core will) and the delta is
//     smaller, or, for a package not in the stable layout, as its exact bytes. The inflated body grows only with
//     what the stream really holds, up to the announced size; each package's payload is checked against its module
//     cap and the remaining total before it is rebuilt.
//   - Chunking for the keychain: the app cuts the container into 16 KiB chunks and writes them to the A or B slot
//     with a manifest (TransferManifest) holding every chunk's SHA-256, the total SHA-256, the size, a generation and
//     the index seq. The extension hands the chunks to a Receiver one at a time; the container exists once, in Go.
//
// The extension admits a container's head and packages with AdmitWithFloor, exactly as a v1 blob's: signature,
// index hash, bounds, required cases, the head and the seq floor; KTX only moves bytes. The floor comes from the
// verified head alone, never from the container's header. The extension caps of core/REGISTRY.md §7 hold
// throughout: per module (Package.check, at every ParsePackage) and in total (≤ 2 MiB compressed, ≤ 4 MiB
// inflated); the decoder checks them before it rebuilds a package.

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
)

// Limits of the KTX container and its transfer.
const (
	// ContainerV2Magic starts every CVMX2 container.
	ContainerV2Magic = "CVMX\x02"
	// TransferChunk is the chunk size the app writes (16 KiB). A manifest may name another size within
	// [MinTransferChunk, MaxTransferChunk]; the reader trusts only the manifest.
	TransferChunk    = 16 << 10
	MinTransferChunk = 1 << 10
	MaxTransferChunk = 64 << 10
	// containerHeader is the fixed header: magic, flags (0), seq (8 bytes), inflated body length (4 bytes).
	containerHeader = len(ContainerV2Magic) + 1 + 8 + 4
	// maxBodyOverhead is what the body may hold beyond the payloads: indexes, signatures, manifests, cases and
	// length prefixes.
	maxBodyOverhead = 1 << 20
	maxBody         = ExtensionTotalInflated + maxBodyOverhead

	formRaw   = 0 // the package's raw form
	formDelta = 1 // a CVPD1 delta against the built-in payload
	formExact = 2 // the package's bytes as signed
)

// IsContainerV2 reports whether data is a CVMX2 container rather than a v1 JSON blob.
func IsContainerV2(data []byte) bool { return bytes.HasPrefix(data, []byte(ContainerV2Magic)) }

// ExportV2 returns the CVMX2 container for the tunnel extension: the same modules as Export (every active module
// the extension uses, with the signed index that lists it), each in its smallest form. A module above its extension
// cap, or one that would take the container past the inflated total, is left out, so the extension uses its
// built-in version and the others still arrive (no such package parses today: the module caps sum to less than the
// total). The container carries the same head as Export. It refuses with ErrTooLarge only when the compressed
// container exceeds its total.
func (r *Registry) ExportV2() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	head, err := r.exportHead()
	if err != nil {
		return nil, err
	}
	data, _, err := exportV2(r.live, head)
	return data, err
}

// exportV2 builds the container for live and head and returns the ids it left out. r.mu is held.
func exportV2(live map[string]*liveModule, head *exportIndex) ([]byte, []string, error) {
	var skipped []string
	var indexes []exportIndex
	type entry struct {
		form  byte
		index int
		data  []byte
	}
	var packages []entry
	positions := map[uint64]int{}
	var seq uint64
	inflated := 0
	for _, id := range moduleOrder {
		lm := live[id]
		if !definitions[id].extension || lm.status != StatusActive || lm.raw == nil {
			continue
		}
		form, data, size, err := smallestForm(lm.raw.container)
		if err != nil || inflated+size > ExtensionTotalInflated {
			skipped = append(skipped, id)
			continue
		}
		position, ok := positions[lm.raw.seq]
		if !ok {
			position = len(indexes)
			positions[lm.raw.seq] = position
			indexes = append(indexes, exportIndex{Index: lm.raw.index, Sig: lm.raw.sig})
		}
		seq = max(seq, lm.raw.seq)
		inflated += size
		packages = append(packages, entry{form, position, data})
	}
	var body bytes.Buffer
	writeUvarint(&body, uint64(len(indexes)))
	for _, ix := range indexes {
		writeUvarint(&body, uint64(len(ix.Index)))
		body.Write(ix.Index)
		writeUvarint(&body, uint64(len(ix.Sig)))
		body.Write(ix.Sig)
	}
	writeUvarint(&body, uint64(len(packages)))
	for _, p := range packages {
		body.WriteByte(p.form)
		writeUvarint(&body, uint64(p.index))
		writeUvarint(&body, uint64(len(p.data)))
		body.Write(p.data)
	}
	if head == nil {
		body.WriteByte(0)
	} else {
		body.WriteByte(1)
		writeUvarint(&body, uint64(len(head.Index)))
		body.Write(head.Index)
		writeUvarint(&body, uint64(len(head.Sig)))
		body.Write(head.Sig)
		if parsed, err := ParseIndex(head.Index); err == nil {
			seq = max(seq, parsed.Seq)
		}
	}
	if body.Len() > maxBody {
		return nil, skipped, ErrTooLarge.with("隧道扩展的模块总量")
	}
	var out bytes.Buffer
	out.WriteString(ContainerV2Magic)
	out.WriteByte(0)
	var fixed [12]byte
	binary.BigEndian.PutUint64(fixed[:8], seq)
	binary.BigEndian.PutUint32(fixed[8:], uint32(body.Len()))
	out.Write(fixed[:])
	w, _ := flate.NewWriter(&out, flate.BestCompression)
	w.Write(body.Bytes())
	w.Close()
	if out.Len() > ExtensionTotalCompressed {
		return nil, skipped, ErrTooLarge.with("隧道扩展的模块总量")
	}
	return out.Bytes(), skipped, nil
}

// smallestForm returns the form a package travels in, its bytes and its inflated payload size (the sum of its
// files).
func smallestForm(container []byte) (byte, []byte, int, error) {
	p, raw, err := packageRaw(container)
	if errors.Is(err, errNotCanonical) {
		p, err = ParsePackage(container)
		if err != nil {
			return 0, nil, 0, err
		}
		return formExact, container, payloadSize(p), nil
	}
	if err != nil {
		return 0, nil, 0, err
	}
	size := payloadSize(p)
	if delta, err := MakePackageDelta(container); err == nil && len(delta) < len(raw) {
		return formDelta, delta, size, nil
	}
	return formRaw, raw, size, nil
}

func payloadSize(p *Package) int {
	n := 0
	for _, f := range p.Files {
		n += len(f.Data)
	}
	return n
}

// maxExtensionCap is the largest extension cap of the registry (definition.capBytes), in bytes.
func maxExtensionCap() int {
	largest := 0
	for _, def := range definitions {
		largest = max(largest, def.capBytes())
	}
	return largest
}

// fitsExtension reports whether the extension can carry lm as module id next to the other modules in use: the
// totals (its own cap is Package.check's, so a version above it never verifies). ModulesActivate calls it, so an
// activated version always reaches the extension. r.mu is held.
func (r *Registry) fitsExtension(id string, lm *liveModule) error {
	if !definitions[id].extension {
		return nil
	}
	if _, _, _, err := smallestForm(lm.raw.container); err != nil {
		return err
	}
	live := make(map[string]*liveModule, len(r.live))
	for k, v := range r.live {
		live[k] = v
	}
	live[id] = lm
	// The head is left out: it is the same for every candidate and well within the body's overhead.
	_, skipped, err := exportV2(live, nil)
	if err != nil {
		return err
	}
	if slices.Contains(skipped, id) {
		return ErrTooLarge.with("隧道扩展的模块总量")
	}
	return nil
}

// importV2 is ImportWithFloor for a CVMX2 container: it decodes the container and hands its head and the packages
// it could rebuild to AdmitWithFloor, which decides what is used and returns the floor. A package that could not be
// rebuilt (over its cap or the total, a delta against another base, a broken raw form) then falls back on its own,
// as a v1 package that fails verification does. A container that cannot be read at all puts every extension module
// on its built-in version with reason transfer and leaves the floor unchanged. r.mu is not held.
func (r *Registry) importV2(data []byte, floor uint64) (uint64, error) {
	c, err := decodeContainerV2(data)
	if err != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		live := map[string]*liveModule{}
		for _, id := range moduleOrder {
			live[id] = builtinLive(id)
		}
		markTransfer(live)
		r.live, r.head = live, nil
		r.applyAll()
		return floor, err
	}
	packages := make([]ImportPackage, 0, len(c.packages))
	var failed []containerPackage
	for _, p := range c.packages {
		if p.err != nil {
			failed = append(failed, p)
			continue
		}
		packages = append(packages, ImportPackage{Index: SignedIndex{Index: p.sp.index, Sig: p.sp.sig}, Data: p.sp.container})
	}
	kept, err := r.AdmitWithFloor(c.head, packages, floor)
	if len(failed) == 0 {
		return kept, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var problems []string
	for _, p := range failed {
		def, known := definitions[p.id]
		switch {
		case !known:
			problems = append(problems, p.err.Error())
		case r.live[p.id].status != StatusBuiltin:
			problems = append(problems, fmt.Sprintf("%s：重复的模块", def.title))
		default:
			r.live[p.id] = importFallback(p.id, p.err)
			r.apply(p.id)
			problems = append(problems, fmt.Sprintf("%s：%s", def.title, p.err.Error()))
		}
	}
	joined := strings.Join(problems, "；")
	if err != nil {
		return kept, fmt.Errorf("%w；%s", err, joined)
	}
	return kept, errors.New(joined)
}

// containerV2 is a decoded container: its packages and its head (nil when it carries none).
type containerV2 struct {
	packages []containerPackage
	head     *SignedIndex
}

// containerPackage is one package read from a container: rebuilt and ready to verify, or the reason it could not
// be rebuilt. id is empty when not even the module is known.
type containerPackage struct {
	id   string
	sp   signedPackage
	size int
	err  error
}

// decodeContainerV2 inflates and parses a container. A container that cannot be read at all is an error; a
// package that cannot be rebuilt is returned with its error, so only its module falls back.
func decodeContainerV2(data []byte) (*containerV2, error) {
	refuse := ErrFormat.with("模块数据")
	if len(data) > ExtensionTotalCompressed {
		return nil, ErrTooLarge.with("模块数据")
	}
	if len(data) < containerHeader || !IsContainerV2(data) || data[len(ContainerV2Magic)] != 0 {
		return nil, refuse
	}
	size := binary.BigEndian.Uint32(data[containerHeader-4 : containerHeader])
	if size > maxBody {
		return nil, ErrTooLarge.with("模块数据")
	}
	// Two passes: the first inflates into a counter, so a header that announces more than the stream holds (or an
	// inflation bomb that holds more) is refused with nothing allocated; the second inflates into one buffer of
	// exactly the announced size. Peak: the body once, plus flate's window.
	// bytes.Reader is an io.ByteReader, so flate reads no byte past the end of its stream.
	inflate := func(dst io.Writer) (int64, bool) {
		compressed := bytes.NewReader(data[containerHeader:])
		zr := flate.NewReader(compressed)
		n, err := io.Copy(dst, io.LimitReader(zr, int64(size)+1))
		if err != nil {
			return n, false
		}
		var extra [1]byte
		k, err := zr.Read(extra[:])
		return n, k == 0 && err == io.EOF && compressed.Len() == 0
	}
	if n, ok := inflate(io.Discard); !ok || n != int64(size) {
		return nil, refuse
	}
	buf := &fixedWriter{b: make([]byte, 0, size)}
	if n, ok := inflate(buf); !ok || n != int64(size) {
		return nil, refuse
	}
	body := buf.b
	r := deltaReader{data: body}
	count, ok := r.uvarint()
	if !ok || count > MaxIndexEntries {
		return nil, refuse
	}
	indexes := make([]exportIndex, 0, count)
	for i := uint64(0); i < count; i++ {
		index, ok1 := r.bytes(MaxIndexSize)
		sig, ok2 := r.bytes(MaxSignatureSize)
		if !ok1 || !ok2 {
			return nil, refuse
		}
		indexes = append(indexes, exportIndex{Index: index, Sig: sig})
	}
	count, ok = r.uvarint()
	if !ok || count > uint64(len(slots)) {
		return nil, refuse
	}
	out := make([]containerPackage, 0, count)
	inflated := 0
	for i := uint64(0); i < count; i++ {
		form, ok1 := r.byte()
		position, ok2 := r.uvarint()
		blob, ok3 := r.bytes(MaxPackageSize)
		if !ok1 || !ok2 || !ok3 || position >= uint64(len(indexes)) {
			return nil, refuse
		}
		p := containerPackage{sp: signedPackage{index: indexes[position].Index, sig: indexes[position].Sig}}
		budget := ExtensionTotalInflated - inflated
		var container []byte
		var err error
		switch form {
		case formRaw:
			p.id, container, err = fromRawForm(blob, budget)
		case formDelta:
			p.id, container, err = applyPackageDelta(blob, budget)
		case formExact:
			// Refuse from the length alone, before any copy or decode: base64 makes a payload of n bytes about 4n/3,
			// and no extension module may carry more than the largest extension cap or the remaining total.
			if len(blob) > (min(budget, maxExtensionCap())+2)/3*4+maxRawHeader {
				err = ErrTooLarge.with("隧道扩展的模块上限")
				break
			}
			container = blob
		default:
			return nil, refuse
		}
		if err == nil {
			var pkg *Package
			if pkg, err = ParsePackage(container); err == nil {
				// ParsePackage has checked the module's cap (Package.check); the total is the container's.
				p.id, p.size = pkg.Manifest.ID, payloadSize(pkg)
				if p.size > budget {
					err = ErrTooLarge.with("隧道扩展的模块总量")
				}
			}
		}
		if err == nil {
			inflated += p.size
		} else {
			container = nil
		}
		p.sp.container, p.err = container, err
		out = append(out, p)
	}
	c := &containerV2{packages: out}
	switch hasHead, ok := r.byte(); {
	case !ok || hasHead > 1:
		return nil, refuse
	case hasHead == 1:
		index, ok1 := r.bytes(MaxIndexSize)
		sig, ok2 := r.bytes(MaxSignatureSize)
		if !ok1 || !ok2 {
			return nil, refuse
		}
		c.head = &SignedIndex{Index: index, Sig: sig}
	}
	if r.more() {
		return nil, refuse
	}
	return c, nil
}

// fixedWriter appends into a slice of fixed capacity and refuses to grow it.
type fixedWriter struct{ b []byte }

func (w *fixedWriter) Write(p []byte) (int, error) {
	if len(p) > cap(w.b)-len(w.b) {
		return 0, io.ErrShortWrite
	}
	w.b = append(w.b, p...)
	return len(p), nil
}

// markTransfer sets every extension module of live to its built-in version with status fallback and reason
// transfer.
func markTransfer(live map[string]*liveModule) {
	for _, id := range moduleOrder {
		if !definitions[id].extension {
			continue
		}
		lm := builtinLive(id)
		lm.status = StatusFallback
		lm.reason = ReasonTransfer
		lm.notice = fmt.Sprintf("模块数据未能完整传到隧道扩展，已改用内置 v%d", lm.number)
		live[id] = lm
	}
}

// ImportUnavailable puts every module on its built-in version when the extension could not read the module data:
// ReasonLocked (status builtin; it started before the first unlock) or ReasonTransfer (status fallback; the data
// did not arrive intact after the retries). Any other reason is ReasonTransfer.
func (r *Registry) ImportUnavailable(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	live := map[string]*liveModule{}
	for _, id := range moduleOrder {
		live[id] = builtinLive(id)
	}
	if reason == ReasonLocked {
		for _, id := range moduleOrder {
			if definitions[id].extension {
				live[id].reason = ReasonLocked
			}
		}
	} else {
		markTransfer(live)
	}
	r.live = live
	r.applyAll()
}

// TransferManifest describes one KTX slot in the keychain: written by the app next to the chunks, read by the
// extension before any chunk. JSON, at most maxManifest bytes.
type TransferManifest struct {
	V int `json:"v"`
	// Gen is the writer's generation; head names the slot with the newest.
	Gen uint64 `json:"gen"`
	// Seq is the largest index seq among the container's packages (for N8a's anti-rollback in the extension).
	Seq uint64 `json:"seq"`
	// Size is the container's length; Chunk the chunk size; the last chunk may be shorter.
	Size  int64 `json:"size"`
	Chunk int   `json:"chunk"`
	// SHA256 is the container's SHA-256 and Chunks each chunk's, in lowercase hexadecimal.
	SHA256 string   `json:"sha256"`
	Chunks []string `json:"chunks"`
}

const (
	transferVersion = 2
	maxManifest     = 16 << 10
)

// NewTransferManifest returns the manifest of a container written as gen in chunks of TransferChunk bytes.
func NewTransferManifest(container []byte, gen uint64) (*TransferManifest, error) {
	if len(container) == 0 || len(container) > ExtensionTotalCompressed {
		return nil, ErrTooLarge.with("模块数据")
	}
	m := &TransferManifest{V: transferVersion, Gen: gen, Size: int64(len(container)), Chunk: TransferChunk, SHA256: sha256Hex(container)}
	if IsContainerV2(container) && len(container) >= containerHeader {
		m.Seq = binary.BigEndian.Uint64(container[len(ContainerV2Magic)+1:])
	}
	for off := 0; off < len(container); off += TransferChunk {
		m.Chunks = append(m.Chunks, sha256Hex(container[off:min(off+TransferChunk, len(container))]))
	}
	return m, nil
}

// EncodeTransferManifest writes a manifest as JSON.
func EncodeTransferManifest(m *TransferManifest) ([]byte, error) { return encodeJSON(m) }

// ParseTransferManifest decodes and checks a manifest: version, size within the extension's compressed total,
// chunk size within bounds, one well-formed digest per chunk.
func ParseTransferManifest(data []byte) (*TransferManifest, error) {
	refuse := ErrFormat.with("模块传输清单")
	if len(data) > maxManifest {
		return nil, refuse
	}
	var m TransferManifest
	if err := decodeStrict(data, &m); err != nil {
		return nil, refuse
	}
	if m.V != transferVersion || m.Size <= 0 || m.Chunk < MinTransferChunk || m.Chunk > MaxTransferChunk ||
		!hexPattern.MatchString(m.SHA256) {
		return nil, refuse
	}
	if m.Size > ExtensionTotalCompressed {
		return nil, ErrTooLarge.with("模块数据")
	}
	if int64(len(m.Chunks)) != (m.Size+int64(m.Chunk)-1)/int64(m.Chunk) {
		return nil, refuse
	}
	for _, c := range m.Chunks {
		if !hexPattern.MatchString(c) {
			return nil, refuse
		}
	}
	return &m, nil
}

// Receiver reassembles a container in the extension, one chunk at a time, checking each chunk's digest as it
// arrives and the total digest at the end. It allocates the container once, after the manifest passed.
type Receiver struct {
	m     *TransferManifest
	buf   []byte
	total hash.Hash
	next  int
}

// NewReceiver starts a transfer from a manifest's JSON.
func NewReceiver(manifest []byte) (*Receiver, error) {
	m, err := ParseTransferManifest(manifest)
	if err != nil {
		return nil, err
	}
	return &Receiver{m: m, buf: make([]byte, 0, m.Size), total: sha256.New()}, nil
}

// Manifest returns the manifest the transfer follows.
func (rc *Receiver) Manifest() TransferManifest { return *rc.m }

// errChunk refuses a chunk that is out of turn, of the wrong length or with the wrong digest.
var errChunk = &Error{ReasonTransfer, "模块数据分块不符"}

// Add appends the next chunk. A chunk out of turn, of the wrong length or with the wrong digest is refused; the
// transfer is then dead and the caller starts again from head.
func (rc *Receiver) Add(chunk []byte) error {
	if rc.next >= len(rc.m.Chunks) {
		return errChunk
	}
	want := rc.m.Chunk
	if rc.next == len(rc.m.Chunks)-1 {
		want = int(rc.m.Size) - rc.next*rc.m.Chunk
	}
	sum := sha256.Sum256(chunk)
	if len(chunk) != want || hex.EncodeToString(sum[:]) != rc.m.Chunks[rc.next] {
		rc.next = len(rc.m.Chunks) + 1
		return errChunk
	}
	rc.buf = append(rc.buf, chunk...)
	rc.total.Write(chunk)
	rc.next++
	return nil
}

// Container returns the reassembled container once every chunk arrived and the total digest matches.
func (rc *Receiver) Container() ([]byte, error) {
	if rc.next != len(rc.m.Chunks) || hex.EncodeToString(rc.total.Sum(nil)) != rc.m.SHA256 {
		return nil, errChunk
	}
	return rc.buf, nil
}
