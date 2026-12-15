package modules

// KTX, the module transfer to the tunnel extension (DESIGN13 §3.12, ROADMAP16 decision 28, D13-KTX).
//
// The v1 export is one JSON blob of base64 packages written as one keychain item. KTX replaces it with:
//
//   - CVMX2, a binary container: a small header, then one DEFLATE stream of length-prefixed indexes, signatures,
//     packages and the app's last accepted index with its signature (the head, N8a). A package travels in its raw
//     form (files as raw bytes, no base64), or as a delta against its module's built-in payload when the module
//     registered one (delta.go; none does yet: tracker-core will) and the delta is smaller; a package not in the
//     stable layout (EncodePackage's) does not travel at all. The inflated body grows only with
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
	// maxContainerOverhead is what one container may carry beyond its packages' payloads, all packages together:
	// indexes, signatures, the head, raw-form headers (manifests and cases), package deltas, and any package the
	// decoder refuses. The exporter and the decoder charge the same bytes (containerCharge), so what one writes the
	// other reads. A real container needs a few KiB (an index, its signature, a few cases per module).
	maxContainerOverhead = 256 << 10
	// maxContainerArrays bounds the proofs and cases JSON of all a container's packages together: decoded, checked
	// and re-encoded (and parsed again at verification) they cost many times their bytes, unlike payload bytes. A
	// real package carries well under 1 KiB of them.
	maxContainerArrays = 32 << 10
	// prefixSlack covers what no charge counts: length prefixes, forms and positions (a few bytes per element).
	prefixSlack = 16 << 10

	formRaw   = 0 // the package's raw form
	formDelta = 1 // a CVPD1 delta against the built-in payload
)

// maxBody is the largest body a container may announce: one payload per module the extension uses, each at its cap,
// and the overhead. Every other byte of a body is charged to the overhead, so a valid container never needs more.
func maxBody() int {
	sum := 0
	for _, def := range definitions {
		sum += def.transferBytes()
	}
	return min(sum, ExtensionTotalInflated) + maxContainerOverhead + prefixSlack
}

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
	inflated, overhead, arrays := 0, 0, 0
	if head != nil {
		overhead = len(head.Index) + len(head.Sig)
	}
	for _, id := range moduleOrder {
		lm := live[id]
		if !definitions[id].extension || lm.status != StatusActive || lm.raw == nil {
			continue
		}
		f, err := smallestForm(lm.raw.container)
		charge := f.charge
		position, ok := positions[lm.raw.seq]
		if !ok {
			charge += len(lm.raw.index) + len(lm.raw.sig)
		}
		if err != nil || inflated+f.payload > ExtensionTotalInflated || overhead+charge > maxContainerOverhead ||
			arrays+f.arrays > maxContainerArrays {
			skipped = append(skipped, id)
			continue
		}
		if !ok {
			position = len(indexes)
			positions[lm.raw.seq] = position
			indexes = append(indexes, exportIndex{Index: lm.raw.index, Sig: lm.raw.sig})
		}
		seq = max(seq, lm.raw.seq)
		inflated += f.payload
		overhead += charge
		arrays += f.arrays
		packages = append(packages, entry{f.form, position, f.data})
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
	if body.Len() > maxBody() {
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

// exportHead is the head ExportV2 carries, as Export's: the app's last accepted index, or the head the extension's registry
// imported; nil when there is none. Without its head a blob would look older than it is and the extension could
// refuse it whole. r.mu is held.
func (r *Registry) exportHead() (*exportIndex, error) {
	if r.dir == "" {
		if r.head == nil {
			return nil, nil
		}
		head := *r.head
		return &head, nil
	}
	if r.st.Seq == 0 {
		return nil, nil
	}
	index, ierr := readBounded(r.path(indexFileName(r.st.Seq)), MaxIndexSize)
	sig, serr := readBounded(r.path(sigFileName(r.st.Seq)), MaxSignatureSize)
	if ierr != nil || serr != nil {
		return nil, ErrStorage.with("更新索引")
	}
	return &exportIndex{Index: index, Sig: sig}, nil
}

// exportForm is how a package travels: its form and bytes, its inflated payload size (the sum of its files), what
// it charges to the container's overhead (containerCharge) and the bytes of its proofs and cases JSON (charged to
// maxContainerArrays).
type exportForm struct {
	form    byte
	data    []byte
	payload int
	charge  int
	arrays  int
}

// smallestForm returns the smallest form a package travels in. A package not in EncodePackage's layout has no form
// the extension reads (every tool writes that layout): it is refused, so Activate refuses it and the export leaves
// it out.
func smallestForm(container []byte) (exportForm, error) {
	p, raw, err := packageRaw(container)
	if errors.Is(err, errNotCanonical) {
		return exportForm{}, ErrFormat.with("模块包不是标准布局，隧道扩展无法读取")
	}
	if err != nil {
		return exportForm{}, err
	}
	proofs, cases, err := rawArrays(p)
	if err != nil {
		return exportForm{}, err
	}
	f := exportForm{form: formRaw, data: raw, payload: payloadSize(p), arrays: len(proofs) + len(cases)}
	f.charge = containerCharge(formRaw, len(raw), f.payload, len(raw)-f.payload)
	if delta, err := MakePackageDelta(container); err == nil && len(delta) < len(raw) {
		f.form, f.data = formDelta, delta
		f.charge = containerCharge(formDelta, len(delta), f.payload, len(raw)-f.payload)
	}
	return f, nil
}

// containerCharge is what a package charges to its container's overhead: a raw form its header (rawOverhead, the
// raw form beyond the payload), a delta its own bytes and the header it rebuilds. The payload itself counts against
// the module's cap and the inflated total instead.
func containerCharge(form byte, blob, payload, rawOverhead int) int {
	if form == formDelta {
		return blob + rawOverhead
	}
	return rawOverhead
}

func payloadSize(p *Package) int {
	n := 0
	for _, f := range p.Files {
		n += len(f.Data)
	}
	return n
}

// fitsExtension reports whether the extension can carry lm as module id next to the other modules in use: the
// totals (its own cap is Package.check's, so a version above it never verifies). ModulesActivate calls it, so an
// activated version always reaches the extension. r.mu is held.
func (r *Registry) fitsExtension(id string, lm *liveModule) error {
	if !definitions[id].extension {
		return nil
	}
	if _, err := smallestForm(lm.raw.container); err != nil {
		return err
	}
	live := make(map[string]*liveModule, len(r.live))
	for k, v := range r.live {
		live[k] = v
	}
	live[id] = lm
	head, err := r.exportHead()
	if err != nil {
		return err
	}
	_, skipped, err := exportV2(live, head)
	if err != nil {
		return err
	}
	if slices.Contains(skipped, id) {
		return ErrTooLarge.with("隧道扩展的模块总量")
	}
	return nil
}

// importV2 is ImportWithFloor for a CVMX2 container: it decodes the container and hands its head and every package
// to AdmitWithFloor, which decides what is used and returns the floor. A package that could not be rebuilt (over the
// total, a delta against another base, a broken raw form) goes in with its error, so it falls back in its place in
// the order, as a v1 package that fails verification does, and its index still counts for the head checks. A
// container that cannot be read at all puts every extension module on its built-in version with reason transfer
// (the chunks were checked, so this is a transfer fault, not a refusal) and leaves the floor unchanged. r.mu is not
// held.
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
	for _, p := range c.packages {
		packages = append(packages, ImportPackage{Index: SignedIndex{Index: p.sp.index, Sig: p.sp.sig},
			Data: p.sp.container, id: p.id, failed: p.err})
	}
	return r.AdmitWithFloor(c.head, packages, floor)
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

// decodeContainerV2 inflates and parses a container. A container that cannot be read at all, or that carries more
// than maxContainerOverhead beyond its payloads, is an error; a package that cannot be rebuilt is returned with its
// error, so only its module falls back.
//
// Bounds, all checked before the bytes they guard are allocated: the body is at most maxBody and inflated in two
// passes (the first only counts), so it exists once at its true size; a module the extension does not use, or one
// already seen in the container (the first copy decides, as in AdmitWithFloor), is refused from its id before any
// case is decoded or any byte rebuilt; every payload is within its module's cap and the inflated total; everything
// else is charged to one overhead allowance for the whole container, and the proofs and cases JSON (which cost many
// times their bytes once decoded and re-encoded) to a smaller budget of their own (maxContainerArrays). A rebuilt
// package has passed Package.check; the decoder does not parse it again (verifyPackage does, at admission).
func decodeContainerV2(data []byte) (*containerV2, error) {
	refuse := ErrFormat.with("模块数据")
	tooLarge := ErrTooLarge.with("模块数据")
	if len(data) > ExtensionTotalCompressed {
		return nil, tooLarge
	}
	if len(data) < containerHeader || !IsContainerV2(data) || data[len(ContainerV2Magic)] != 0 {
		return nil, refuse
	}
	size := binary.BigEndian.Uint32(data[containerHeader-4 : containerHeader])
	if int64(size) > int64(maxBody()) {
		return nil, tooLarge
	}
	// Two passes: the first inflates into a counter, so a header that announces more than the stream holds (or an
	// inflation bomb that holds more) is refused with nothing allocated; the second inflates into one buffer of
	// exactly the announced size. bytes.Reader is an io.ByteReader, so flate reads no byte past its stream.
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
	r := deltaReader{data: buf.b}
	allowance, arraysLeft := maxContainerOverhead, maxContainerArrays
	charge := func(n int) bool {
		allowance -= n
		return allowance >= 0
	}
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
		if !charge(len(index) + len(sig)) {
			return nil, tooLarge
		}
		// Copies (within the allowance), so that nothing returned keeps the body alive.
		indexes = append(indexes, exportIndex{Index: bytes.Clone(index), Sig: bytes.Clone(sig)})
	}
	count, ok = r.uvarint()
	if !ok || count > uint64(len(slots)) {
		return nil, refuse
	}
	out := make([]containerPackage, 0, count)
	seen := map[string]bool{}
	admit := func(id string) error {
		def, known := definitions[id]
		switch {
		case !known:
			return ErrUnknownModule.with(id)
		case !def.extension:
			return ErrFormat.withf("%s 不在隧道扩展中使用", def.title)
		case seen[id]:
			return ErrFormat.withf("%s：重复的模块", def.title)
		}
		seen[id] = true
		return nil
	}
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
		var rb rebuilt
		var err error
		switch form {
		case formRaw:
			rb, err = fromRawForm(blob, rebuildLimits{payload: budget, header: allowance, arrays: arraysLeft, admit: admit})
		case formDelta:
			if !charge(len(blob)) {
				return nil, tooLarge
			}
			rb, err = applyPackageDelta(blob, rebuildLimits{payload: budget, header: allowance, arrays: arraysLeft, admit: admit})
		default:
			return nil, refuse
		}
		// Charges, as containerCharge: a rebuilt package's header (a delta's own bytes were charged above); a refused
		// package pays all its bytes, payload included.
		if err == nil {
			if !charge(rb.overhead) {
				return nil, tooLarge
			}
			inflated += rb.payload
		} else {
			n := len(blob)
			if form == formDelta {
				n = rb.overhead
			}
			if !charge(n) {
				return nil, tooLarge
			}
		}
		arraysLeft -= rb.arrays
		p.id, p.size, p.err = rb.id, rb.payload, err
		if err == nil {
			p.sp.container = rb.container
		}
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
		if !charge(len(index) + len(sig)) {
			return nil, tooLarge
		}
		c.head = &SignedIndex{Index: bytes.Clone(index), Sig: bytes.Clone(sig)}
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
	// Seq is the container's header seq (its head's, or its newest package index's), unsigned: for display and
	// logs only. It is never a floor: the extension's floor comes from ModulesImportCommit, from the signed head.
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
