package modules

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// withGuardBase registers the built-in exemption-guard lists as a delta base for one test.
func withGuardBase(t *testing.T) {
	t.Helper()
	base := guardFiles(t, nil)
	registerDeltaBase(ExemptionGuard, func() map[string][]byte { return base })
	t.Cleanup(func() {
		deltaBasesMu.Lock()
		delete(deltaBases, ExemptionGuard)
		deltaBasesMu.Unlock()
	})
}

func TestDeltaRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	base := random(100_000)
	cases := map[string][]byte{
		"same":     bytes.Clone(base),
		"empty":    {},
		"fresh":    random(5000),
		"insert":   append(append(bytes.Clone(base[:40_000]), random(37)...), base[40_000:]...),
		"delete":   append(bytes.Clone(base[:10_000]), base[10_500:]...),
		"move":     append(bytes.Clone(base[60_000:]), base[:60_000]...),
		"tail":     append(bytes.Clone(base), random(3)...),
		"tiny":     base[:5],
		"repeated": bytes.Repeat(base[:16], 1000),
	}
	for name, target := range cases {
		delta := MakeDelta(base, target)
		got, err := ApplyDelta(base, delta, MaxDeltaOutput)
		if err != nil || !bytes.Equal(got, target) {
			t.Fatalf("%s: round trip failed: %v", name, err)
		}
		if len(delta) > len(target)+100 {
			t.Fatalf("%s: delta %d bytes for a %d-byte target", name, len(delta), len(target))
		}
	}
	// Small edits cost a few bytes.
	if d := MakeDelta(base, cases["insert"]); len(d) > 200 {
		t.Fatalf("an insertion of 37 bytes costs %d", len(d))
	}
	// Another base, a smaller output cap, a changed byte: refused.
	delta := MakeDelta(base, cases["insert"])
	if _, err := ApplyDelta(random(10), delta, MaxDeltaOutput); err == nil {
		t.Fatal("applied to another base")
	}
	if _, err := ApplyDelta(base, delta, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("output cap: %v", err)
	}
	bad := bytes.Clone(delta)
	bad[len(bad)-1] ^= 1
	if _, err := ApplyDelta(base, bad, MaxDeltaOutput); err == nil {
		t.Fatal("a changed literal passed the result digest")
	}
}

func TestDeltaRefusesBadRanges(t *testing.T) {
	base := []byte("0123456789abcdef0123456789abcdef")
	header := func(size uint64, target []byte) *bytes.Buffer {
		var b bytes.Buffer
		b.WriteString(deltaMagic)
		bs, ts := sha256.Sum256(base), sha256.Sum256(target)
		b.Write(bs[:])
		writeUvarint(&b, size)
		b.Write(ts[:])
		return &b
	}
	// A copy past the end of base.
	b := header(4, []byte("efgh"))
	b.WriteByte(opCopy)
	writeUvarint(b, 30)
	writeUvarint(b, 4)
	if _, err := ApplyDelta(base, b.Bytes(), MaxDeltaOutput); err == nil {
		t.Fatal("copy past the end")
	}
	// An offset that overflows.
	b = header(4, base[:4])
	b.WriteByte(opCopy)
	writeUvarint(b, ^uint64(0))
	writeUvarint(b, 4)
	if _, err := ApplyDelta(base, b.Bytes(), MaxDeltaOutput); err == nil {
		t.Fatal("overflowing offset")
	}
	// More operations than the cap, each of one byte.
	target := bytes.Repeat([]byte{'0'}, MaxDeltaOps+1)
	b = header(uint64(len(target)), target)
	for range MaxDeltaOps + 1 {
		b.WriteByte(opCopy)
		writeUvarint(b, 0)
		writeUvarint(b, 1)
	}
	if _, err := ApplyDelta(base, b.Bytes(), MaxDeltaOutput); err == nil {
		t.Fatal("operation cap")
	}
	// A short result.
	b = header(8, base[:8])
	b.WriteByte(opCopy)
	writeUvarint(b, 0)
	writeUvarint(b, 4)
	if _, err := ApplyDelta(base, b.Bytes(), MaxDeltaOutput); err == nil {
		t.Fatal("short result")
	}
}

func TestPackageDelta(t *testing.T) {
	withGuardBase(t)
	pub := newPublisher(t)
	container := pub.add(ExemptionGuard, 2, guardFiles(t, func(l *names.Lists) { l.Resolvers = append(l.Resolvers, testResolver) }), nil)
	delta, err := MakePackageDelta(container)
	if err != nil {
		t.Fatal(err)
	}
	if len(delta) > 1024 || len(delta)*4 > len(container) {
		t.Fatalf("delta of one added entry: %d bytes for a %d-byte package", len(delta), len(container))
	}
	id, got, err := ApplyPackageDelta(delta)
	if err != nil || id != ExemptionGuard || !bytes.Equal(got, container) {
		t.Fatalf("delta digest equality: %v", err)
	}
	// A delta whose result names a payload far above the guard's 64 KiB cap is refused before the result exists.
	base, _ := deltaBase(ExemptionGuard)
	var huge bytes.Buffer
	huge.WriteString(packageDeltaMagic)
	writeUvarint(&huge, uint64(len(ExemptionGuard)))
	huge.WriteString(ExemptionGuard)
	huge.Write(make([]byte, 32))
	target := append([]byte{0x40}, []byte(`{"manifest":{"id":"exemption-guard"},"files":[{"name":"stun.txt","size":8000000}],"cases":[]}`)...)
	target[0] = byte(len(target) - 1)
	target = append(target, make([]byte, 8_000_000)...)
	huge.Write(MakeDelta(base, target))
	if _, _, err := ApplyPackageDelta(huge.Bytes()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a delta above the module cap: %v", err)
	}
	// A module without a base, and a package not in the stable layout, have no delta.
	if _, err := MakePackageDelta(pub.add(Throttle, 2, throttleFiles(t, nil), nil)); err == nil {
		t.Fatal("throttle has no delta base")
	}
	relaid := bytes.Replace(container, []byte("\n  "), []byte("\n   "), 1)
	if _, err := ParsePackage(relaid); err != nil {
		t.Fatal(err)
	}
	if _, err := MakePackageDelta(relaid); !errors.Is(err, errNotCanonical) {
		t.Fatalf("a package in another layout: %v", err)
	}
	// A base that changed (another built-in) refuses the delta.
	registerDeltaBase(ExemptionGuard, func() map[string][]byte {
		return guardFiles(t, func(l *names.Lists) { l.STUN = append(l.STUN, "stun.example.org") })
	})
	if _, _, err := ApplyPackageDelta(delta); err == nil {
		t.Fatal("applied against another base")
	}
}

// importAll imports blob into a fresh extension registry trusting pub.
func importAll(t *testing.T, pub *publisher, blob []byte) (*Registry, error) {
	t.Helper()
	extension, err := Open(Options{Keys: pub.keys(), Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	return extension, extension.Import(blob)
}

func TestExportV2Import(t *testing.T) {
	resetConsumers(t)
	withGuardBase(t)
	pub, app := fourModules(t, false)
	v1, err := app.Export()
	if err != nil {
		t.Fatal(err)
	}
	container, err := app.ExportV2()
	if err != nil {
		t.Fatal(err)
	}
	if !IsContainerV2(container) || len(container)*3 > len(v1) {
		t.Fatalf("container %d bytes, v1 blob %d", len(container), len(v1))
	}
	// The guard travels as a delta, the throttle parameters in raw form.
	if f, _ := smallestForm(pub.packages[packageName(ExemptionGuard, 2)]); f.form != formDelta {
		t.Fatalf("guard form %d", f.form)
	}
	if f, _ := smallestForm(pub.packages[packageName(Throttle, 2)]); f.form != formRaw {
		t.Fatalf("throttle form %d", f.form)
	}
	extension, err := importAll(t, pub, container)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	want := map[string]string{Shaper: StatusActive, DomainRisk: StatusBuiltin, ExemptionGuard: StatusActive, Throttle: StatusActive}
	for _, entry := range listLegacy(extension)[:4] {
		if entry.Status != want[entry.ID] || entry.Reason != "" {
			t.Fatalf("imported %+v", entry)
		}
	}
	if names.Check(testResolver, true, nil) != names.ResolverHost || wg.CurrentThrottleParams().TrialGain != 2 {
		t.Fatal("the imported modules are not in effect")
	}
	// The extension exports the same container again, and the same v1 blob: both forms carry the signed bytes.
	if again, err := extension.ExportV2(); err != nil || !bytes.Equal(again, container) {
		t.Fatalf("re-export differs: %v", err)
	}
	if again, err := extension.Export(); err != nil || !bytes.Equal(again, v1) {
		t.Fatalf("v1 re-export differs: %v", err)
	}
	// v1 blobs still import.
	if _, err := importAll(t, pub, v1); err != nil {
		t.Fatalf("v1 import: %v", err)
	}
	// An untrusted key refuses everything; the modules fall back.
	stranger, _ := Open(Options{Keys: newPublisher(t).keys()})
	if err := stranger.Import(container); err == nil {
		t.Fatal("a stranger's registry accepted the container")
	}
}

// rewriteBody inflates a container, lets edit change the body, and deflates it again.
func rewriteBody(t *testing.T, container []byte, edit func([]byte) []byte) []byte {
	t.Helper()
	c, err := decodeContainerV2(container)
	if err != nil || len(c.packages) == 0 {
		t.Fatal(err)
	}
	full := new(bytes.Buffer)
	full.ReadFrom(flate.NewReader(bytes.NewReader(container[containerHeader:])))
	body := edit(full.Bytes())
	out := bytes.Clone(container[:containerHeader])
	binary.BigEndian.PutUint32(out[containerHeader-4:], uint32(len(body)))
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestSpeed)
	w.Write(body)
	w.Close()
	return append(out, buf.Bytes()...)
}

func TestImportV2Refusals(t *testing.T) {
	resetConsumers(t)
	withGuardBase(t)
	pub, app := fourModules(t, false)
	container, err := app.ExportV2()
	if err != nil {
		t.Fatal(err)
	}
	// A changed byte of the throttle parameters (inside its raw form): only throttle falls back, with reason hash.
	changed := rewriteBody(t, container, func(body []byte) []byte {
		return bytes.Replace(body, []byte(`"trialGain": 2`), []byte(`"trialGain": 3`), 1)
	})
	if bytes.Equal(changed, container) {
		t.Fatal("the edit did not apply")
	}
	extension, err := importAll(t, pub, changed)
	if err == nil {
		t.Fatal("a changed package was accepted")
	}
	list := listLegacy(extension)
	if list[3].Status != StatusFallback || list[3].Reason != ErrHash.Code || list[0].Status != StatusActive || list[2].Status != StatusActive {
		t.Fatalf("after a changed package: %+v / %+v", list[3], list[0])
	}
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatal("a refused throttle module is in effect")
	}
	// A delta whose base no longer matches: the guard falls back, the others stay.
	registerDeltaBase(ExemptionGuard, func() map[string][]byte {
		return guardFiles(t, func(l *names.Lists) { l.STUN = append(l.STUN, "stun.example.org") })
	})
	extension, err = importAll(t, pub, container)
	if err == nil || listLegacy(extension)[2].Status != StatusFallback || listLegacy(extension)[0].Status != StatusActive {
		t.Fatalf("a delta against another base: %v %+v", err, listLegacy(extension)[2])
	}
	withGuardBase(t)

	// Truncated, extended or garbled containers: every extension module falls back with reason transfer.
	for name, bad := range map[string][]byte{
		"truncated": container[:len(container)-10],
		"trailing":  append(bytes.Clone(container), 0),
		"header":    container[:containerHeader-1],
		"flags":     append(append([]byte(ContainerV2Magic), 1), container[len(ContainerV2Magic)+1:]...),
		"body":      rewriteBody(t, container, func(b []byte) []byte { return append(b, 0) }),
	} {
		extension, err := importAll(t, pub, bad)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		for _, e := range listLegacy(extension)[:4] {
			if e.ID != DomainRisk && (e.Status != StatusFallback || e.Reason != ReasonTransfer) {
				t.Fatalf("%s: %+v", name, e)
			}
		}
	}
}

func TestInflationBomb(t *testing.T) {
	// A header that announces a body above the cap is refused before allocation.
	var c bytes.Buffer
	c.WriteString(ContainerV2Magic)
	c.WriteByte(0)
	var fixed [12]byte
	binary.BigEndian.PutUint32(fixed[8:], uint32(maxBody()+1))
	c.Write(fixed[:])
	if _, err := decodeContainerV2(c.Bytes()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized header: %v", err)
	}
	// A valid empty body ("no indexes, no packages, no head") followed by more inflated bytes than the header announces, and
	// one shorter than it announces: both refused.
	container := func(announced uint32, body []byte) []byte {
		var c bytes.Buffer
		c.WriteString(ContainerV2Magic)
		c.WriteByte(0)
		var fixed [12]byte
		binary.BigEndian.PutUint32(fixed[8:], announced)
		c.Write(fixed[:])
		w, _ := flate.NewWriter(&c, flate.BestCompression)
		w.Write(body)
		w.Close()
		return c.Bytes()
	}
	if _, err := decodeContainerV2(container(3, []byte{0, 0, 0})); err != nil {
		t.Fatalf("the empty container: %v", err)
	}
	bomb := container(3, append([]byte{0, 0, 0}, make([]byte, 64<<20)...))
	if len(bomb) > ExtensionTotalCompressed {
		t.Fatalf("bomb is %d bytes", len(bomb))
	}
	for name, bad := range map[string][]byte{"bomb": bomb, "short": container(1000, []byte{0, 0, 0})} {
		if _, err := decodeContainerV2(bad); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// A header announcing the largest body over a tiny stream allocates about what the stream holds.
	lying := container(uint32(maxBody()), []byte{0, 0, 0})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 10 {
		decodeContainerV2(lying)
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / 10; per > 256<<10 {
		t.Fatalf("a lying header cost %d bytes per decode", per)
	}
	// Larger than the compressed total: refused unread.
	if _, err := decodeContainerV2(make([]byte, ExtensionTotalCompressed+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized container: %v", err)
	}
}

// The module caps are Package.check's (definition.capBytes): a package above its cap is refused wherever it is
// parsed, so it can be neither built, staged, activated nor imported; the decoder's limits are the same caps.
func TestExtensionCaps(t *testing.T) {
	if payloadLimit(Throttle) != 32<<10 || payloadLimit(DomainRisk) != MaxPackageSize {
		t.Fatalf("limits %d %d", payloadLimit(Throttle), payloadLimit(DomainRisk))
	}
	for id, def := range definitions {
		if payloadLimit(id) != def.transferBytes() && def.capBytes() != 0 {
			t.Fatalf("%s: decoder limit %d, transfer limit %d", id, payloadLimit(id), def.transferBytes())
		}
	}
	big := throttleFiles(t, nil)
	big["params.json"] = append(bytes.TrimRight(big["params.json"], "\n}"), []byte(strings.Repeat(" ", 40<<10)+"}\n")...)
	if _, err := loadThrottle(big); err != nil {
		t.Fatalf("throttle parameters cannot be padded: %v", err)
	}
	m := Manifest{ID: Throttle, Version: 2, Title: definitions[Throttle].title, Kind: KindParams, Bounds: 1}
	if _, err := NewPackage(m, big, nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a package above the throttle cap was built: %v", err)
	}
	data, err := encodeJSON(&Package{Format: PackageFormat, V: PackageVersion, Manifest: m, Cases: []Case{},
		Files: []File{{Name: "params.json", SHA256: sha256Hex(big["params.json"]), Data: big["params.json"]}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePackage(data); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a package above the throttle cap parsed: %v", err)
	}
	if _, err := smallestForm(data); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("the export took a package above its cap: %v", err)
	}
}

func TestTransferChunks(t *testing.T) {
	resetConsumers(t)
	pub, app := fourModules(t, false)
	container, err := app.ExportV2()
	if err != nil {
		t.Fatal(err)
	}
	// A container of several chunks: pad with an exact-form copy is not possible, so use a synthetic one too.
	for _, data := range [][]byte{container, bytes.Repeat([]byte("x"), 3*TransferChunk+5), bytes.Repeat([]byte("y"), TransferChunk)} {
		m, err := NewTransferManifest(data, 7)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := EncodeTransferManifest(m)
		rc, err := NewReceiver(encoded)
		if err != nil {
			t.Fatal(err)
		}
		for off := 0; off < len(data); off += TransferChunk {
			if err := rc.Add(data[off:min(off+TransferChunk, len(data))]); err != nil {
				t.Fatal(err)
			}
		}
		got, err := rc.Container()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("reassembly: %v", err)
		}
	}
	m, _ := NewTransferManifest(container, 3)
	if m.Seq != 1 || m.Gen != 3 {
		t.Fatalf("manifest seq %d gen %d", m.Seq, m.Gen)
	}
	encoded, _ := EncodeTransferManifest(m)
	// A chunk from another generation, a missing chunk, a reordered chunk: refused, and the transfer is dead.
	rc, _ := NewReceiver(encoded)
	if err := rc.Add(append([]byte{1}, container[1:min(TransferChunk, len(container))]...)); err == nil {
		t.Fatal("a changed chunk passed")
	}
	if err := rc.Add(container[:min(TransferChunk, len(container))]); err == nil {
		t.Fatal("a dead transfer took a chunk")
	}
	if _, err := rc.Container(); err == nil {
		t.Fatal("a dead transfer returned a container")
	}
	rc, _ = NewReceiver(encoded)
	if _, err := rc.Container(); err == nil {
		t.Fatal("an empty transfer returned a container")
	}
	// Several chunks: a missing one and two swapped ones are refused.
	long := bytes.Repeat([]byte("0123456789"), 4*TransferChunk/10)
	lm, _ := NewTransferManifest(long, 4)
	le, _ := EncodeTransferManifest(lm)
	chunks := [][]byte{long[:TransferChunk], long[TransferChunk : 2*TransferChunk], long[2*TransferChunk : 3*TransferChunk], long[3*TransferChunk:]}
	rc, _ = NewReceiver(le)
	if rc.Add(chunks[0]) != nil || rc.Add(chunks[2]) == nil {
		t.Fatal("a missing chunk was not noticed")
	}
	distinct := bytes.Clone(long)
	distinct[TransferChunk] = 'x'
	dm, _ := NewTransferManifest(distinct, 5)
	de, _ := EncodeTransferManifest(dm)
	rc, _ = NewReceiver(de)
	if rc.Add(distinct[:TransferChunk]) != nil || rc.Add(distinct[2*TransferChunk:3*TransferChunk]) == nil {
		t.Fatal("a reordered chunk was accepted")
	}
	rc, _ = NewReceiver(le)
	for _, c := range chunks[:3] {
		rc.Add(c)
	}
	if _, err := rc.Container(); err == nil {
		t.Fatal("a transfer without its last chunk returned a container")
	}
	// Manifests out of bounds.
	for name, bad := range map[string]func(*TransferManifest){
		"size":    func(m *TransferManifest) { m.Size = ExtensionTotalCompressed + 1 },
		"chunk":   func(m *TransferManifest) { m.Chunk = 10 },
		"count":   func(m *TransferManifest) { m.Chunks = append(m.Chunks, m.Chunks[0]) },
		"digest":  func(m *TransferManifest) { m.SHA256 = "00" },
		"version": func(m *TransferManifest) { m.V = 1 },
	} {
		c := *m
		c.Chunks = append([]string(nil), m.Chunks...)
		bad(&c)
		data, _ := EncodeTransferManifest(&c)
		if _, err := NewReceiver(data); err == nil {
			t.Fatalf("%s: manifest accepted", name)
		}
	}
	if _, err := NewReceiver([]byte(`{"v":2,"x":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	_ = pub
}

func TestImportUnavailable(t *testing.T) {
	resetConsumers(t)
	pub, app := fourModules(t, false)
	container, _ := app.ExportV2()
	extension, err := importAll(t, pub, container)
	if err != nil {
		t.Fatal(err)
	}
	extension.ImportUnavailable(ReasonLocked)
	for _, e := range listLegacy(extension)[:4] {
		wantReason := ReasonLocked
		if e.ID == DomainRisk {
			wantReason = ""
		}
		if e.Status != StatusBuiltin || e.Reason != wantReason {
			t.Fatalf("locked: %+v", e)
		}
	}
	if wg.CurrentThrottleParams() != wg.DefaultThrottleParams() {
		t.Fatal("locked extension kept a module")
	}
	extension.ImportUnavailable(ReasonTransfer)
	if e := listLegacy(extension)[0]; e.Status != StatusFallback || e.Reason != ReasonTransfer || e.Notice == "" {
		t.Fatalf("transfer: %+v", e)
	}
}

// TestTransferEnumeration models the A/B protocol of the handoff in memory (it is not DESIGN13's E2, which runs on
// the real KeychainChunkStore in Swift): a writer fills the inactive slot chunk by chunk, writes its manifest and
// flips head; a reader that starts at any step of the write reads the old container or the new one, never a mixed
// one, and a slot read half-written under the old manifest is refused by the chunk digests.
func TestTransferEnumeration(t *testing.T) {
	old := bytes.Repeat([]byte("old!"), 9000)   // 3 chunks
	next := bytes.Repeat([]byte("new?"), 13000) // 4 chunks
	type slot struct {
		manifest []byte
		chunks   [][]byte
	}
	chunk := func(data []byte) [][]byte {
		var out [][]byte
		for off := 0; off < len(data); off += TransferChunk {
			out = append(out, data[off:min(off+TransferChunk, len(data))])
		}
		return out
	}
	mOld, _ := NewTransferManifest(old, 1)
	eOld, _ := EncodeTransferManifest(mOld)
	mNew, _ := NewTransferManifest(next, 2)
	eNew, _ := EncodeTransferManifest(mNew)
	// The writer's steps: overwrite each chunk of slot B, then its manifest, then head.
	newChunks := chunk(next)
	steps := len(newChunks) + 2
	// Interleave: the reader reads head, manifest and k chunks; the writer advances w steps between two reads.
	read := func(slots [2]*slot, head int) ([]byte, error) {
		s := slots[head]
		rc, err := NewReceiver(s.manifest)
		if err != nil {
			return nil, err
		}
		for _, c := range s.chunks {
			if err := rc.Add(c); err != nil {
				return nil, err
			}
		}
		return rc.Container()
	}
	runs := 0
	for writerAt := 0; writerAt <= steps; writerAt++ {
		// A stale slot B from an earlier, interrupted write of other bytes.
		slots := [2]*slot{{eOld, chunk(old)}, {eOld, chunk(old)[:1]}}
		head := 0
		for s := 0; s < writerAt; s++ {
			switch {
			case s < len(newChunks):
				if s < len(slots[1].chunks) {
					slots[1].chunks[s] = newChunks[s]
				} else {
					slots[1].chunks = append(slots[1].chunks, newChunks[s])
				}
			case s == len(newChunks):
				slots[1].manifest = eNew
			default:
				head = 1
			}
		}
		got, err := read(slots, head)
		runs++
		switch {
		case err != nil:
			t.Fatalf("writer at %d: reader refused a consistent head: %v", writerAt, err)
		case head == 0 && !bytes.Equal(got, old), head == 1 && !bytes.Equal(got, next):
			t.Fatalf("writer at %d: mixed container", writerAt)
		}
		// A reader that reads the manifest of B before the flip and its chunks during the write sees a refusal.
		if writerAt > 0 && writerAt < len(newChunks) {
			if _, err := read([2]*slot{nil, {eOld, slots[1].chunks}}, 1); err == nil {
				t.Fatalf("writer at %d: a half-written slot passed", writerAt)
			}
		}
	}
	if runs != steps+1 {
		t.Fatal("not every step ran")
	}
}

func FuzzDelta(f *testing.F) {
	// A guard base, so that package deltas reach fromRawForm and the caps.
	guardBase := map[string][]byte{"resolvers.txt": []byte("dns.example\n"), "stun.txt": []byte("stun.example\n")}
	registerDeltaBase(ExemptionGuard, func() map[string][]byte { return guardBase })
	f.Cleanup(func() {
		deltaBasesMu.Lock()
		delete(deltaBases, ExemptionGuard)
		deltaBasesMu.Unlock()
	})
	var seed bytes.Buffer
	seed.WriteString(packageDeltaMagic)
	writeUvarint(&seed, uint64(len(ExemptionGuard)))
	seed.WriteString(ExemptionGuard)
	seed.Write(make([]byte, 32))
	seed.Write(MakeDelta(baseForm(guardBase), []byte("\x02{}")))
	f.Add(seed.Bytes())
	base := bytes.Repeat([]byte("cuven-ktx-base-0123456789"), 40)
	f.Add(MakeDelta(base, base))
	f.Add(MakeDelta(base, append(bytes.Clone(base[:100]), "inserted"...)))
	f.Add(MakeDelta(base, []byte("fresh bytes only")))
	f.Fuzz(func(t *testing.T, delta []byte) {
		out, err := ApplyDelta(base, delta, 1<<16)
		if err == nil && len(out) > 1<<16 {
			t.Fatal("output above the cap")
		}
		ApplyPackageDelta(delta)
	})
}

func FuzzContainerV2(f *testing.F) {
	f.Add([]byte(ContainerV2Magic + "\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x05"))
	var c bytes.Buffer
	c.WriteString(ContainerV2Magic)
	c.WriteByte(0)
	c.Write(make([]byte, 8))
	c.Write([]byte{0, 0, 0, 3})
	w, _ := flate.NewWriter(&c, flate.BestSpeed)
	w.Write([]byte{0, 0, 0})
	w.Close()
	f.Add(c.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		decodeContainerV2(data)
		if rc, err := NewReceiver(data); err == nil {
			rc.Add(data)
		}
	})
}

// BenchmarkApplyDelta1MiB: rebuilding a 1 MiB payload (tracker-core under bounds v2) from a delta of a few edits.
// Budget (DESIGN13 §7.1): the whole KTX import ≤ 50 ms.
func BenchmarkApplyDelta1MiB(b *testing.B) {
	rng := rand.New(rand.NewPCG(3, 4))
	base := make([]byte, 1<<20)
	for i := range base {
		base[i] = byte(rng.Uint32())
	}
	target := append(append(bytes.Clone(base[:300_000]), "a new tracker suffix\n"...), base[300_100:]...)
	delta := MakeDelta(base, target)
	b.SetBytes(int64(len(target)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ApplyDelta(base, delta, MaxDeltaOutput); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkImportV2: the extension's import of today's three extension modules from a CVMX2 container.
func BenchmarkImportV2(b *testing.B) {
	t := &testing.T{}
	pub, app := fourModules(t, false)
	container, err := app.ExportV2()
	if err != nil {
		b.Fatal(err)
	}
	extension, _ := Open(Options{Keys: pub.keys()})
	b.SetBytes(int64(len(container)))
	b.ReportAllocs()
	for b.Loop() {
		if err := extension.Import(container); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkImportV1 is the same import from the v1 JSON blob, for comparison.
func BenchmarkImportV1(b *testing.B) {
	t := &testing.T{}
	pub, app := fourModules(t, false)
	blob, err := app.Export()
	if err != nil {
		b.Fatal(err)
	}
	extension, _ := Open(Options{Keys: pub.keys()})
	b.ReportAllocs()
	for b.Loop() {
		if err := extension.Import(blob); err != nil {
			b.Fatal(err)
		}
	}
}

// The inflated total: every module at its cap, plus the body's overhead, fits the totals, so a container of valid
// packages never meets them; the decoder and the export still hold them as a second line.
func TestExtensionTotals(t *testing.T) {
	// Every slot the extension will carry, defined yet or not: their caps fit the total, and the largest body is
	// what the defined ones need plus the overhead.
	slotSum, defSum := 0, 0
	for _, s := range slots {
		if s.site != SiteApp {
			slotSum += s.capKiB << 10
		}
	}
	for _, def := range definitions {
		defSum += def.transferBytes()
	}
	if slotSum > ExtensionTotalInflated || maxBody() != defSum+maxContainerOverhead+prefixSlack {
		t.Fatalf("the slot caps sum to %d bytes (total %d), maxBody %d", slotSum, ExtensionTotalInflated, maxBody())
	}
	resetConsumers(t)
	_, app := fourModules(t, false)
	app.mu.Lock()
	err := app.fitsExtension(Throttle, app.live[Throttle])
	app.mu.Unlock()
	if err != nil {
		t.Fatalf("fitsExtension: %v", err)
	}
}

// The floor comes from the container's signed head (N8a), never from its header: a container older than the floor
// is refused whole, one without its head cannot pass a floor, and a header seq raised by hand raises nothing.
func TestContainerHead(t *testing.T) {
	resetConsumers(t)
	withGuardBase(t)
	pub, app := fourModules(t, false)
	container, err := app.ExportV2()
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeContainerV2(container)
	if err != nil || c.head == nil {
		t.Fatalf("the container has no head: %v", err)
	}
	head, err := ParseIndex(c.head.Index)
	if err != nil {
		t.Fatal(err)
	}
	seq := head.Seq
	if binary.BigEndian.Uint64(container[len(ContainerV2Magic)+1:]) != seq {
		t.Fatal("the header seq is not the head's")
	}
	extension, err := Open(Options{Keys: pub.keys(), Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	if floor, err := extension.ImportWithFloor(container, 0); err != nil || floor != seq {
		t.Fatalf("import: floor %d, %v", floor, err)
	}
	if again, err := extension.ExportV2(); err != nil || !bytes.Equal(again, container) {
		t.Fatalf("re-export differs: %v", err)
	}
	if floor, err := extension.ImportWithFloor(container, seq+1); !errors.Is(err, ErrRollback) || floor != seq+1 {
		t.Fatalf("a container below the floor: %d, %v", floor, err)
	}
	for _, e := range listLegacy(extension)[:4] {
		if e.ID != DomainRisk && (e.Status != StatusFallback || e.Reason != ErrRollback.Code) {
			t.Fatalf("after a container below the floor: %+v", e)
		}
	}
	// Without its head: imported only at floor 0, and the floor stays.
	headless := rewriteBody(t, container, func(body []byte) []byte {
		cut := len(body) - (1 + uvarintLen(len(c.head.Index)) + len(c.head.Index) + uvarintLen(len(c.head.Sig)) + len(c.head.Sig))
		return append(bytes.Clone(body[:cut]), 0)
	})
	if hc, err := decodeContainerV2(headless); err != nil || hc.head != nil || len(hc.packages) != len(c.packages) {
		t.Fatalf("the headless container: %v", err)
	}
	if floor, err := extension.ImportWithFloor(headless, 0); err != nil || floor != 0 {
		t.Fatalf("a headless container at floor 0: %d, %v", floor, err)
	}
	if floor, err := extension.ImportWithFloor(headless, 1); !errors.Is(err, ErrRollback) || floor != 1 {
		t.Fatalf("a headless container above floor 0: %d, %v", floor, err)
	}
	// A header seq raised by hand (the body is untouched) is not a floor.
	raised := bytes.Clone(container)
	binary.BigEndian.PutUint64(raised[len(ContainerV2Magic)+1:], seq+100)
	if floor, err := extension.ImportWithFloor(raised, 0); err != nil || floor != seq {
		t.Fatalf("a raised header seq: floor %d, %v", floor, err)
	}
	// A head byte other than 0 or 1 is a broken container.
	broken := rewriteBody(t, headless, func(body []byte) []byte { body[len(body)-1] = 2; return body })
	if floor, err := extension.ImportWithFloor(broken, 3); err == nil || floor != 3 || listLegacy(extension)[3].Reason != ReasonTransfer {
		t.Fatalf("a broken head byte: %d, %v", floor, err)
	}
}

func uvarintLen(n int) int {
	var b [binary.MaxVarintLen64]byte
	return binary.PutUvarint(b[:], uint64(n))
}

// A package not in EncodePackage's layout has no form the extension reads: the export refuses it (so Activate
// does), and a container naming any form but raw and delta is refused whole, unread.
func TestNonCanonicalRefused(t *testing.T) {
	files := throttleFiles(t, nil)
	p, err := NewPackage(Manifest{ID: Throttle, Version: 2, Title: definitions[Throttle].title, Kind: KindParams, Bounds: 1}, files, nil)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePackage(compact); err != nil {
		t.Fatalf("the compact package does not parse: %v", err)
	}
	if _, err := smallestForm(compact); !errors.Is(err, ErrFormat) {
		t.Fatalf("a non-canonical package was given a form: %v", err)
	}
	if _, err := decodeContainerV2(buildContainer([]exportIndex{{Index: []byte("{}")}}, nil, containerPart{2, 0, compact})); !errors.Is(err, ErrFormat) {
		t.Fatalf("form 2: %v", err)
	}
}

// containerPart is one package of a hand-built container: its form, its bytes and the position of its index.
type containerPart struct {
	form  byte
	index int
	data  []byte
}

// buildContainer writes a CVMX2 container from parts (header seq 0: it is never read as a floor).
func buildContainer(indexes []exportIndex, head *exportIndex, parts ...containerPart) []byte {
	var body bytes.Buffer
	writeUvarint(&body, uint64(len(indexes)))
	for _, ix := range indexes {
		writeUvarint(&body, uint64(len(ix.Index)))
		body.Write(ix.Index)
		writeUvarint(&body, uint64(len(ix.Sig)))
		body.Write(ix.Sig)
	}
	writeUvarint(&body, uint64(len(parts)))
	for _, p := range parts {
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
	}
	var c bytes.Buffer
	c.WriteString(ContainerV2Magic)
	c.WriteByte(0)
	var fixed [12]byte
	binary.BigEndian.PutUint32(fixed[8:], uint32(body.Len()))
	c.Write(fixed[:])
	w, _ := flate.NewWriter(&c, flate.BestSpeed)
	w.Write(body.Bytes())
	w.Close()
	return c.Bytes()
}

// A package the container cannot rebuild is admitted by the same rules as one that fails verification: in its
// place in the order, and under the head and floor checks even when it is the only package.
func TestContainerFailedPackages(t *testing.T) {
	resetConsumers(t)
	withGuardBase(t)
	pub, app := fourModules(t, false)
	container, err := app.ExportV2()
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeContainerV2(container)
	if err != nil {
		t.Fatal(err)
	}
	head := exportIndex{Index: c.head.Index, Sig: c.head.Sig}
	parsed, _ := ParseIndex(head.Index)
	seq := parsed.Seq
	guard := pub.packages[packageName(ExemptionGuard, 2)]
	_, guardRaw, err := packageRaw(guard)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := MakePackageDelta(guard)
	if err != nil {
		t.Fatal(err)
	}
	indexes := []exportIndex{head}
	// The guard's delta against another base cannot be rebuilt.
	otherBase := func() {
		registerDeltaBase(ExemptionGuard, func() map[string][]byte {
			return guardFiles(t, func(l *names.Lists) { l.STUN = append(l.STUN, "stun.example.org") })
		})
	}
	open := func() *Registry {
		r, err := Open(Options{Keys: pub.keys(), Publish: true})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	guardEntry := func(r *Registry) ListEntry {
		for _, e := range listLegacy(r) {
			if e.ID == ExemptionGuard {
				return e
			}
		}
		t.Fatal("no guard entry")
		return ListEntry{}
	}

	otherBase()
	onlyFailed := buildContainer(indexes, &head, containerPart{formDelta, 0, delta})
	// Below the floor: refused whole with reason rollback, the head is not kept, the floor stays.
	r := open()
	if floor, err := r.ImportWithFloor(onlyFailed, seq+1); !errors.Is(err, ErrRollback) || floor != seq+1 {
		t.Fatalf("a failed package below the floor: %d, %v", floor, err)
	}
	if e := guardEntry(r); e.Status != StatusFallback || e.Reason != ErrRollback.Code {
		t.Fatalf("after a failed package below the floor: %+v", e)
	}
	if again, err := r.ExportV2(); err != nil {
		t.Fatal(err)
	} else if d, err := decodeContainerV2(again); err != nil || d.head != nil {
		t.Fatalf("a refused container's head was kept: %v", err)
	}
	// At the floor: the guard falls back on its own error, the verified head raises the floor.
	if floor, err := r.ImportWithFloor(onlyFailed, 0); err == nil || floor != seq {
		t.Fatalf("a failed package at the floor: %d, %v", floor, err)
	}
	if e := guardEntry(r); e.Status != StatusFallback || e.Reason == ErrRollback.Code {
		t.Fatalf("after a failed package: %+v", e)
	}
	// Headless with a floor: refused whole.
	if floor, err := r.ImportWithFloor(buildContainer(indexes, nil, containerPart{formDelta, 0, delta}), 1); !errors.Is(err, ErrRollback) || floor != 1 {
		t.Fatalf("a headless failed package above floor 0: %d, %v", floor, err)
	}
	// A head signed by someone else: refused whole.
	stranger := newPublisher(t)
	stranger.add(Throttle, 2, throttleFiles(t, nil), nil)
	sIndex, sSig := stranger.publish()
	if _, err := r.ImportWithFloor(buildContainer(indexes, &exportIndex{Index: sIndex, Sig: sSig}, containerPart{formDelta, 0, delta}), 0); !errors.Is(err, ErrSignature) {
		t.Fatalf("a stranger's head: %v", err)
	}
	// The first of two packages of a module decides, as in v1: a failed one before a good one is a fallback.
	r = open()
	r.ImportWithFloor(buildContainer(indexes, &head, containerPart{formDelta, 0, delta}, containerPart{formRaw, 0, guardRaw}), 0)
	if e := guardEntry(r); e.Status != StatusFallback {
		t.Fatalf("a failed package before a good one: %+v", e)
	}
	withGuardBase(t)
	// A package whose index is newer than the head: refused whole.
	newer, newerSig := pub.publish()
	if _, err := r.ImportWithFloor(buildContainer([]exportIndex{{Index: newer, Sig: newerSig}}, &head, containerPart{formRaw, 0, guardRaw}), 0); !errors.Is(err, ErrRollback) {
		t.Fatalf("a package index newer than the head: %v", err)
	}
	// A truncated head, or bytes after it: a broken container.
	good := buildContainer(indexes, &head, containerPart{formRaw, 0, guardRaw})
	for name, bad := range map[string][]byte{
		"truncated": rewriteBody(t, good, func(b []byte) []byte { return b[:len(b)-1] }),
		"trailing":  rewriteBody(t, good, func(b []byte) []byte { return append(b, 1) }),
	} {
		if floor, err := r.ImportWithFloor(bad, 4); err == nil || floor != 4 || guardEntry(r).Reason != ReasonTransfer {
			t.Fatalf("%s head: %d, %v", name, floor, err)
		}
	}
	if floor, err := r.ImportWithFloor(good, 0); err != nil || floor != seq || guardEntry(r).Status != StatusActive {
		t.Fatalf("the hand-built container: %d, %v", floor, err)
	}
}

// randomText returns n incompressible bytes of JSON-safe letters.
func randomText(rng *rand.Rand, n int) []byte {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rng.IntN(len(letters))]
	}
	return b
}

// atCap returns the raw form of a package of module id (bounds 1) whose files fill its cap with incompressible
// bytes, or nil when the module's files cannot be filled that way.
func atCap(t *testing.T, rng *rand.Rand, id string) []byte { return atCapWith(t, rng, id, nil) }

// atCapWith is atCap with cases.
func atCapWith(t *testing.T, rng *rand.Rand, id string, cases []Case) []byte {
	t.Helper()
	def := definitions[id]
	files := map[string][]byte{}
	fill := func(names []string, limit int) {
		for i, name := range names {
			n := limit / len(names)
			if i == 0 {
				n += limit % len(names)
			}
			files[name] = randomText(rng, n)
		}
	}
	bounds := 1
	if def.heads != nil {
		// A multi-head module at its transfer limit: every head at its own cap (bounds 2, as the module requires).
		bounds = 2
		for _, h := range def.heads {
			fill(h.required, h.capKiB<<10)
		}
	} else {
		fill(def.required(1), def.capBytes())
	}
	p, err := NewPackage(Manifest{ID: id, Version: 9, Title: def.title, Kind: def.kind, Bounds: bounds}, files, cases)
	if err != nil {
		t.Fatalf("%s at its cap: %v", id, err)
	}
	raw, err := rawForm(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rawParts writes a raw form from its parts: id, manifest JSON, proofs JSON, no files, cases JSON.
func rawParts(id string, manifest, proofs, cases []byte) []byte {
	var b bytes.Buffer
	for _, part := range [][]byte{[]byte(id), manifest, proofs} {
		writeUvarint(&b, uint64(len(part)))
		b.Write(part)
	}
	writeUvarint(&b, 0)
	writeUvarint(&b, uint64(len(cases)))
	b.Write(cases)
	return b.Bytes()
}

// emptyObjects returns a JSON array of n empty objects, the cheapest bytes per decoded element.
func emptyObjects(n int) []byte {
	a := append([]byte("["), bytes.Repeat([]byte("{},"), n)...)
	return append(a[:len(a)-1], ']')
}

// casesPadding returns a raw form of module id whose proofs and cases are n bytes of amplifying empty objects (never
// decoded when the decoder refuses the module from its id).
func casesPadding(id string, n int) []byte {
	manifest := []byte(`{"version":9,"title":"x","kind":"` + string(definitions[id].kind) + `","notes":"","bounds":1}`)
	return rawParts(id, manifest, emptyObjects(n/6), emptyObjects(n/6))
}

// An app-only module is refused from its id: nothing of it is rebuilt or parsed, whatever its size.
func TestAppOnlyRawRefused(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	files := map[string][]byte{}
	for _, name := range definitions[DomainRisk].required(1) {
		files[name] = randomText(rng, (200<<10)/len(definitions[DomainRisk].required(1)))
	}
	p := &Package{Format: PackageFormat, V: PackageVersion, Manifest: Manifest{ID: DomainRisk, Version: 9, Kind: definitions[DomainRisk].kind, Bounds: 1}, Cases: []Case{}}
	for _, name := range definitions[DomainRisk].required(1) {
		p.Files = append(p.Files, File{Name: name, SHA256: sha256Hex(files[name]), Data: files[name]})
	}
	raw, err := rawForm(p)
	if err != nil {
		t.Fatal(err)
	}
	container := buildContainer([]exportIndex{{Index: []byte("{}")}}, nil, containerPart{formRaw, 0, raw})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c, err := decodeContainerV2(container)
	runtime.ReadMemStats(&after)
	if err != nil || len(c.packages) != 1 || c.packages[0].err == nil || c.packages[0].sp.container != nil {
		t.Fatalf("an app-only raw package: %v %+v", err, c)
	}
	// The body once, the flate readers, the header: no rebuild (it would cost the payload twice more).
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > uint64(len(raw))+256<<10 {
		t.Fatalf("%d bytes allocated for a %d-byte app-only package", alloc, len(raw))
	}
}

// The worst container within the caps: every module the extension uses at its cap, incompressible; the throttle
// parameters with as many accepted cases as the arrays budget holds (each at the rune limits, so decoded, checked,
// re-encoded and parsed again at verification), as ASCII or as invalid UTF-8 (refused unread: it would re-encode
// three times larger); then the rest of the overhead as copies the decoder refuses, carrying amplifying empty proofs
// and cases; an index and a head. The whole import, container included, stays within DESIGN13 §3.12's 6 MiB
// (TotalAlloc counts every allocation, freed or not, so it bounds the peak).
func TestImportPeakWorstCase(t *testing.T) {
	resetConsumers(t)
	// Throttle cases at the rune limits, as many as fit maxContainerArrays.
	var cases []Case
	for i := 0; ; i++ {
		c := Case{Name: fmt.Sprintf("c%03d", i) + strings.Repeat("n", maxCaseName-4), Input: strings.Repeat("i", maxCaseInput),
			Expect: expectClean, Window: &WindowCase{Sent: 100, Received: 100}}
		if data, _ := json.Marshal(append(cases, c)); len(data)+2 > maxContainerArrays || len(cases) == maxCases {
			break
		}
		cases = append(cases, c)
	}
	for _, variant := range []string{"ascii", "invalid utf-8"} {
		rng := rand.New(rand.NewPCG(5, 6))
		index := exportIndex{Index: randomText(rng, 8<<10), Sig: randomText(rng, 64)}
		head := exportIndex{Index: randomText(rng, 8<<10), Sig: randomText(rng, 64)}
		var parts []containerPart
		used := 2 * (len(index.Index) + len(index.Sig))
		for _, id := range moduleOrder {
			if !definitions[id].extension {
				continue
			}
			var raw []byte
			if id == Throttle {
				raw = atCapWith(t, rng, id, cases)
				if variant == "invalid utf-8" {
					raw = bytes.ReplaceAll(raw, []byte(strings.Repeat("i", maxCaseInput)), bytes.Repeat([]byte{0xff}, maxCaseInput))
					used += definitions[id].capBytes() // refused: charged in full
				}
			} else {
				raw = atCap(t, rng, id)
			}
			used += len(raw) - definitions[id].transferBytes()
			parts = append(parts, containerPart{formRaw, 0, raw})
		}
		// The rest of the overhead: copies of modules already carried (refused as duplicates, charged in full).
		left := maxContainerOverhead - used - 4<<10
		for left > 1<<10 && len(parts) < len(slots) {
			n := min(left-512, 256<<10)
			parts = append(parts, containerPart{formRaw, 0, casesPadding(Throttle, n)})
			left -= n + 512
		}
		container := buildContainer([]exportIndex{index}, &head, parts...)
		c, err := decodeContainerV2(container)
		if err != nil {
			t.Fatalf("%s: the worst container does not decode: %v", variant, err)
		}
		accepted := 0
		for _, p := range c.packages {
			if p.err == nil {
				accepted++
			}
		}
		extensionModules := 0
		for _, id := range moduleOrder {
			if definitions[id].extension {
				extensionModules++
			}
		}
		if want := map[string]int{"ascii": extensionModules, "invalid utf-8": extensionModules - 1}[variant]; accepted != want {
			t.Fatalf("%s: %d of %d packages accepted, want %d", variant, accepted, len(parts), want)
		}
		extension, err := Open(Options{Keys: newPublisher(t).keys(), Publish: true})
		if err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		extension.ImportWithFloor(container, 0)
		runtime.ReadMemStats(&after)
		total := after.TotalAlloc - before.TotalAlloc + uint64(len(container))
		t.Logf("%s: %d cases, container %d bytes, import allocated %d, together %d", variant, len(cases), len(container),
			after.TotalAlloc-before.TotalAlloc, total)
		if total > 6<<20 {
			t.Fatalf("%s: the worst import takes %d bytes with its container, above 6 MiB", variant, total)
		}
	}
}

// The module is admitted before anything of its raw form beyond the id is decoded: a refused copy whose one case
// carries 200 KiB costs next to nothing.
func TestAdmitBeforeDecode(t *testing.T) {
	big := append(append([]byte(`[{"name":"x","input":"`), bytes.Repeat([]byte("i"), 200<<10)...), `"}]`...)
	raw := rawParts("throttle", []byte(`{"version":9,"title":"x","kind":"params","notes":"","bounds":1}`), emptyObjects(50_000), big)
	refused := errors.New("refused")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := fromRawForm(raw, rebuildLimits{payload: MaxPackageSize, header: maxRawHeader, arrays: maxRawHeader,
		admit: func(string) error { return refused }})
	runtime.ReadMemStats(&after)
	if err != refused {
		t.Fatalf("admit was not asked first: %v", err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 16<<10 {
		t.Fatalf("a refused copy allocated %d bytes", alloc)
	}
	// One element above its byte cap is refused before it is decoded.
	if _, err := decodeArray[Case](big, maxCases, maxCaseBytes); err == nil {
		t.Fatal("a 200 KiB case was decoded")
	}
}

// The rebuild writes EncodePackage's bytes exactly: several files, an empty one, cases with every field, escapes.
func TestEncodePackageSized(t *testing.T) {
	p := &Package{Format: PackageFormat, V: PackageVersion,
		Manifest: Manifest{ID: Throttle, Version: 3, Title: "节流 \"data\": null <&>", Kind: KindParams, Bounds: 2},
		Files:    []File{{Name: "a", Data: []byte{}}, {Name: "b", Data: []byte("\x00\xffdata\": null")}, {Name: "c", Data: bytes.Repeat([]byte{7}, 1000)}},
		Cases: []Case{{Name: `"data": null`, Input: "x", Required: true, Expect: "y", Window: &WindowCase{Sent: 1}, Site: CaseSiteApp},
			{Name: "t", Trace: &TraceCase{Seed: 2, Limit: 0.5}}}}
	for i := range p.Files {
		p.Files[i].SHA256 = sha256Hex(p.Files[i].Data)
	}
	for _, cases := range [][]Case{p.Cases, {}} {
		p.Cases = cases
		want, err := EncodePackage(p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := encodePackageSized(p)
		if err != nil || !bytes.Equal(got, want) || cap(got) != len(got) {
			t.Fatalf("sized encoding differs (%v):\n%s\n%s", err, got, want)
		}
	}
}

// Cases cost a struct each however few bytes they take: the decoder stops at maxCases before decoding more, and a
// header limit smaller than the head's own prefix is refused, not read as unbounded.
func TestCasesBounded(t *testing.T) {
	manifest := []byte(`{"version":9,"title":"x","kind":"params","notes":"","bounds":1}`)
	cases := emptyObjects(80_000)
	raw := bytes.NewBuffer(rawParts("throttle", manifest, []byte("[]"), cases))
	proofs := bytes.NewBuffer(rawParts("throttle", manifest, emptyObjects(80_000), []byte("[]")))
	for name, try := range map[string]struct {
		raw    []byte
		header int
	}{
		"many cases":             {raw.Bytes(), maxRawHeader},
		"many proofs":            {proofs.Bytes(), maxRawHeader},
		"limit below the prefix": {raw.Bytes(), 9},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := fromRawForm(try.raw, rebuildLimits{payload: MaxPackageSize, header: try.header, arrays: maxRawHeader})
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 512<<10 {
			t.Fatalf("%s: %d bytes allocated for %d bytes of cases", name, alloc, len(cases))
		}
	}
}

// An unsigned head of empty index entries is refused by its signature, never parsed: the whole import stays small.
func TestUnsignedHeadBounded(t *testing.T) {
	entries := append([]byte(`{"modules":`), emptyObjects(80_000)...)
	head := &exportIndex{Index: append(entries, '}'), Sig: bytes.Repeat([]byte{1}, 64)}
	container := buildContainer(nil, head)
	extension, err := Open(Options{Keys: newPublisher(t).keys(), Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	// Without packages, and with one (both branches of AdmitWithFloor).
	withPackage := buildContainer([]exportIndex{{Index: []byte("{}")}}, head, containerPart{formRaw, 0, atCap(t, rand.New(rand.NewPCG(7, 8)), Throttle)})
	for name, c := range map[string][]byte{"no package": container, "a package": withPackage} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		floor, _ := extension.ImportWithFloor(c, 3)
		runtime.ReadMemStats(&after)
		if alloc := after.TotalAlloc - before.TotalAlloc; floor != 3 || alloc > 2<<20 {
			t.Fatalf("%s, an unsigned head of %d bytes: floor %d, %d bytes allocated", name, len(head.Index), floor, alloc)
		}
	}
}

// throttleCases returns accepted throttle cases at the rune limits whose JSON is about n bytes.
func throttleCases(n int) []Case {
	var cases []Case
	for i := 0; ; i++ {
		c := Case{Name: fmt.Sprintf("c%03d", i) + strings.Repeat("n", maxCaseName-4), Input: strings.Repeat("i", maxCaseInput),
			Expect: expectClean, Window: &WindowCase{Sent: 100, Received: 100}}
		if data, _ := json.Marshal(append(cases, c)); len(data) > n {
			return cases
		}
		cases = append(cases, c)
	}
}

// guardCases returns accepted exemption-guard cases whose JSON is about n bytes.
func guardCases(n int) []Case {
	var cases []Case
	for i := 0; ; i++ {
		c := Case{Name: fmt.Sprintf("g%03d", i) + strings.Repeat("n", 100), Input: fmt.Sprintf("host%03d.example", i), Expect: expectAllowed}
		if data, _ := json.Marshal(append(cases, c)); len(data) > n || len(cases) == maxCases {
			return cases
		}
		cases = append(cases, c)
	}
}

// The proofs and cases budget is per container: one package above it is refused with ErrTooLarge, unread; two that
// each fit alone do not fit together (the second is refused); the export leaves out what would not fit.
func TestArraysBudget(t *testing.T) {
	resetConsumers(t)
	rng := rand.New(rand.NewPCG(9, 10))
	index := []exportIndex{{Index: []byte("{}")}}
	over := atCapWith(t, rng, Throttle, throttleCases(maxContainerArrays+4<<10))
	c, err := decodeContainerV2(buildContainer(index, nil, containerPart{formRaw, 0, over}))
	if err != nil || !errors.Is(c.packages[0].err, ErrTooLarge) {
		t.Fatalf("one package above the budget: %v %+v", err, c)
	}
	extension, err := Open(Options{Keys: newPublisher(t).keys(), Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	// Against an empty import (which puts every module back on its built-in version): the refused package costs
	// its bytes, not its decoded cases.
	importAlloc := func(container []byte) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		extension.ImportWithFloor(container, 0)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	base := importAlloc(buildContainer(index, nil))
	if alloc := importAlloc(buildContainer(index, nil, containerPart{formRaw, 0, over})); alloc > base+3*uint64(len(over)) {
		t.Fatalf("a package above the budget cost %d bytes over an empty import (%d-byte raw form)", alloc-base, len(over))
	}

	// 20 KiB each: alone each is accepted; together the second is refused.
	pThrottle := atCapWith(t, rng, Throttle, throttleCases(20<<10))
	pGuard := atCapWith(t, rng, ExemptionGuard, guardCases(20<<10))
	for name, raw := range map[string][]byte{"throttle": pThrottle, "guard": pGuard} {
		if c, err := decodeContainerV2(buildContainer(index, nil, containerPart{formRaw, 0, raw})); err != nil || c.packages[0].err != nil {
			t.Fatalf("%s alone: %v %v", name, err, c.packages[0].err)
		}
	}
	c, err = decodeContainerV2(buildContainer(index, nil, containerPart{formRaw, 0, pThrottle}, containerPart{formRaw, 0, pGuard}))
	if err != nil || c.packages[0].err != nil || !errors.Is(c.packages[1].err, ErrTooLarge) {
		t.Fatalf("two packages above the budget together: %v %+v", err, c)
	}

	// The export: a module whose arrays would pass the budget is left out.
	live := map[string]*liveModule{}
	for _, id := range moduleOrder {
		live[id] = builtinLive(id)
	}
	activate := func(id string, files map[string][]byte, cases []Case) {
		p, err := NewPackage(Manifest{ID: id, Version: 2, Title: definitions[id].title, Kind: definitions[id].kind, Bounds: 1}, files, cases)
		if err != nil {
			t.Fatal(err)
		}
		data, err := EncodePackage(p)
		if err != nil {
			t.Fatal(err)
		}
		live[id] = &liveModule{number: 2, status: StatusActive, raw: &signedPackage{seq: 1, index: []byte("{}"), container: data}}
	}
	activate(Throttle, throttleFiles(t, nil), throttleCases(maxContainerArrays+4<<10))
	if _, skipped, err := exportV2(live, nil); err != nil || !slices.Contains(skipped, Throttle) {
		t.Fatalf("a module above the budget was exported: %v %v", skipped, err)
	}
	activate(Throttle, throttleFiles(t, nil), throttleCases(20<<10))
	activate(ExemptionGuard, guardFiles(t, nil), guardCases(20<<10))
	if _, skipped, err := exportV2(live, nil); err != nil || !slices.Equal(skipped, []string{Throttle}) && !slices.Equal(skipped, []string{ExemptionGuard}) {
		t.Fatalf("two modules above the budget together: skipped %v, %v", skipped, err)
	}
}

// The manifest must be valid UTF-8: a title of 0xff bytes, which decoding would turn into U+FFFD and re-encode
// three times larger, is refused.
func TestManifestUTF8(t *testing.T) {
	p, err := NewPackage(Manifest{ID: Throttle, Version: 2, Title: "TTTT", Kind: KindParams, Bounds: 1}, throttleFiles(t, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := rawForm(p)
	if err != nil {
		t.Fatal(err)
	}
	lim := rebuildLimits{payload: MaxPackageSize, header: maxRawHeader, arrays: maxRawHeader}
	if _, err := fromRawForm(raw, lim); err != nil {
		t.Fatalf("the valid raw form: %v", err)
	}
	bad := bytes.Replace(raw, []byte(`"title":"TTTT"`), []byte("\"title\":\"\xff\xff\xff\xff\""), 1)
	if bytes.Equal(bad, raw) {
		t.Fatal("the edit did not apply")
	}
	if _, err := fromRawForm(bad, lim); !errors.Is(err, ErrFormat) {
		t.Fatalf("a manifest with invalid UTF-8: %v", err)
	}
}

// Refused whole (an unsigned head), KTX packages are not parsed again to name their modules: the transfer's ids do.
func TestRefuseAllNoReparse(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 12))
	c, err := decodeContainerV2(buildContainer([]exportIndex{{Index: []byte("{}")}}, nil,
		containerPart{formRaw, 0, atCap(t, rng, Shaper)}, containerPart{formRaw, 0, atCap(t, rng, ExemptionGuard)},
		containerPart{formRaw, 0, atCap(t, rng, Throttle)}))
	if err != nil {
		t.Fatal(err)
	}
	var packages []ImportPackage
	for _, p := range c.packages {
		if p.err != nil {
			t.Fatal(p.err)
		}
		packages = append(packages, ImportPackage{Index: SignedIndex{Index: p.sp.index, Sig: p.sp.sig}, Data: p.sp.container, id: p.id})
	}
	r, err := Open(Options{Keys: newPublisher(t).keys(), Publish: true})
	if err != nil {
		t.Fatal(err)
	}
	head := &SignedIndex{Index: []byte(`{"modules":[]}`), Sig: bytes.Repeat([]byte{1}, 64)}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err = r.AdmitWithFloor(head, packages, 0)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrSignature) || listLegacy(r)[3].Status != StatusFallback {
		t.Fatalf("an unsigned head: %v %+v", err, listLegacy(r)[3])
	}
	// Parsing the three at-cap packages again would cost their payloads (152 KiB) several times over.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<10 {
		t.Fatalf("refusing three KTX packages allocated %d bytes", alloc)
	}
}
