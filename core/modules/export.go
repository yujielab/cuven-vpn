package modules

import (
	"errors"
	"fmt"
	"strings"
)

// MaxExportSize bounds the blob ModulesExportForExtension writes and ModulesImport reads.
const MaxExportSize = 32 << 20

// exportBlob is the opaque blob the app hands the tunnel extension through the keychain: the signed indexes and
// the packages of the active modules the extension uses, and the app's last accepted index (Head). The extension
// re-verifies signatures, hashes, structure, bounds, proofs and the required cases that run in the extension, so a
// changed blob can make it use only versions the owner signed that pass them, or fall back to the built-in versions.
//
// Anti-rollback (N8a): the extension keeps a seq floor of its own (ImportWithFloor), the highest head seq it has
// imported, and a blob with a head imports only packages that head lists. A blob whose head seq is below the floor
// is refused whole, and every module it carries uses its built-in version with reason "rollback". This guards
// against a stale or replayed keychain item and against packages the owner has since withdrawn from the index; it
// does not stop someone who can rewrite the item from choosing any version the current head lists, or from dropping
// modules to their built-in versions. Built from signed parts only, a blob still runs nothing the owner did not sign.
// Index expiry is ignored (an active version stays valid after its index expires).
type exportBlob struct {
	V        int            `json:"v"`
	Indexes  []exportIndex  `json:"indexes"`
	Packages []exportModule `json:"packages"`
	// Head is the app's last accepted index when it has one (absent in blobs written before N8a).
	Head *exportIndex `json:"head,omitempty"`
}

type exportIndex struct {
	Index []byte `json:"index"`
	Sig   []byte `json:"sig"`
}

type exportModule struct {
	// Index is the position in Indexes of the index that lists the package.
	Index int    `json:"index"`
	Data  []byte `json:"data"`
}

// Export returns the blob for the tunnel extension: every active module the extension uses, with the signed index
// that lists it, and the last accepted index as the head. Modules on their built-in versions are left out, so a blob
// without packages means built-ins everywhere. The inflated payload of the packages must fit the extension's total
// (ExtensionTotalInflated); each package already fits its module's cap.
func (r *Registry) Export() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	blob := exportBlob{V: 1, Indexes: []exportIndex{}, Packages: []exportModule{}}
	positions := map[uint64]int{}
	inflated := 0
	for _, id := range moduleOrder {
		lm := r.live[id]
		if !definitions[id].extension || lm.status != StatusActive || lm.raw == nil {
			continue
		}
		position, ok := positions[lm.raw.seq]
		if !ok {
			position = len(blob.Indexes)
			positions[lm.raw.seq] = position
			blob.Indexes = append(blob.Indexes, exportIndex{Index: lm.raw.index, Sig: lm.raw.sig})
		}
		blob.Packages = append(blob.Packages, exportModule{Index: position, Data: lm.raw.container})
		inflated += lm.inflated
	}
	if inflated > ExtensionTotalInflated {
		return nil, ErrTooLarge.withf("扩展中的模块合计最多 %d MiB", ExtensionTotalInflated>>20)
	}
	if r.dir == "" && r.head != nil {
		// The extension's registry exports again the head it imported.
		head := *r.head
		blob.Head = &head
	} else if r.dir != "" && r.st.Seq > 0 {
		// Without its head the blob would look older than it is and the extension could refuse it whole.
		index, ierr := readBounded(r.path(indexFileName(r.st.Seq)), MaxIndexSize)
		sig, serr := readBounded(r.path(sigFileName(r.st.Seq)), MaxSignatureSize)
		if ierr != nil || serr != nil {
			return nil, ErrStorage.with("更新索引")
		}
		blob.Head = &exportIndex{Index: index, Sig: sig}
	}
	data, err := encodeJSON(blob)
	if err != nil || len(data) > MaxExportSize {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Import replaces the versions in use with the blob's packages, in memory only, without a seq floor. See
// ImportWithFloor.
func (r *Registry) Import(data []byte) error {
	_, err := r.ImportWithFloor(data, 0)
	return err
}

// ImportWithFloor replaces the versions in use with the blob's packages, in memory only: each is re-verified
// (signature, hash, structure, bounds, proofs and the required cases that run in the extension). A module whose
// package fails uses its built-in version with StatusFallback and a notice; a module the blob does not carry uses its
// built-in version. An empty blob means built-ins everywhere. The error lists every refusal; the modules that passed
// are in use either way.
//
// floor is the highest head seq the caller imported before (0 for none). The blob's seq is its verified head's, or,
// in a blob without a head (written before N8a), the highest seq of its verified indexes. With a head, an index
// newer than the head refuses the blob, and a package the head does not list falls back (reason "notInIndex"). A blob whose seq is below floor is refused whole: every module it carries uses its built-in
// version with reason "rollback". ImportWithFloor returns the floor the caller keeps from now on: the larger of floor
// and the blob's seq, or floor unchanged when the blob was refused.
func (r *Registry) ImportWithFloor(data []byte, floor uint64) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	live := map[string]*liveModule{}
	for _, id := range moduleOrder {
		live[id] = builtinLive(id)
	}
	var head *exportIndex
	defer func() {
		r.live = live
		r.head = head
		r.applyAll()
	}()
	if len(data) == 0 {
		return floor, nil
	}
	if len(data) > MaxExportSize {
		return floor, ErrTooLarge.with("模块数据")
	}
	var blob exportBlob
	if err := decodeStrict(data, &blob); err != nil || blob.V != 1 {
		return floor, ErrFormat.with("模块数据")
	}
	// The head and every index are verified once, up front: their seqs decide the floor before any package is used.
	var seq uint64
	var listed *Index
	for _, index := range blob.Indexes {
		if VerifySignature(r.keys, index.Index, index.Sig) == nil {
			if parsed, err := ParseIndex(index.Index); err == nil {
				seq = max(seq, parsed.Seq)
			}
		}
	}
	if blob.Head != nil {
		parsedHead, err := ParseIndex(blob.Head.Index)
		if err != nil || VerifySignature(r.keys, blob.Head.Index, blob.Head.Sig) != nil {
			if len(blob.Packages) == 0 {
				return floor, nil // Built-ins everywhere; an unusable head changes nothing.
			}
			head = nil
			return floor, r.refuseAll(live, blob, ErrSignature.with("模块数据的索引"))
		}
		if parsedHead.Seq < seq {
			head = nil
			return floor, r.refuseAll(live, blob, ErrRollback.with("模块数据的索引晚于其头部"))
		}
		seq = parsedHead.Seq
		head = blob.Head
		listed = parsedHead
	}
	if seq < floor && len(blob.Packages) > 0 {
		// A blob that carries no package means built-ins everywhere, which no floor forbids (a fresh app with no
		// accepted index exports one).
		head = nil
		return floor, r.refuseAll(live, blob, ErrRollback.with("模块数据比扩展已用过的旧"))
	}
	var problems []string
	inflated := 0
	for _, p := range blob.Packages {
		if p.Index < 0 || p.Index >= len(blob.Indexes) {
			problems = append(problems, ErrFormat.with("模块数据").Error())
			continue
		}
		index := blob.Indexes[p.Index]
		id, lm, err := r.verifyPackage(&signedPackage{index: index.Index, sig: index.Sig, container: p.Data}, "", 0, extensionCases)
		if _, known := definitions[id]; !known {
			if err == nil {
				err = ErrUnknownModule
			}
			problems = append(problems, err.Error())
			continue
		}
		if live[id].status != StatusBuiltin {
			problems = append(problems, fmt.Sprintf("%s：重复的模块", definitions[id].title))
			continue
		}
		if err == nil && listed != nil && !listed.lists(packageRecord{ID: id, Version: lm.number, SHA256: sha256Hex(p.Data)}) {
			err = ErrNotInIndex.with("模块数据的头部索引未列出这个版本")
		}
		if err == nil && inflated+lm.inflated > ExtensionTotalInflated {
			err = ErrTooLarge.withf("扩展中的模块合计最多 %d MiB", ExtensionTotalInflated>>20)
		}
		if err != nil {
			live[id] = importFallback(id, err)
			problems = append(problems, fmt.Sprintf("%s：%s", definitions[id].title, err.Error()))
			continue
		}
		inflated += lm.inflated
		live[id] = lm
	}
	if len(problems) > 0 {
		return max(floor, seq), errors.New(strings.Join(problems, "；"))
	}
	return max(floor, seq), nil
}

// importFallback is the built-in version of id in place of a package that failed at import with err.
func importFallback(id string, err error) *liveModule {
	fallback := builtinLive(id)
	fallback.status = StatusFallback
	fallback.notice = fmt.Sprintf("已启用的版本未通过校验，已改用内置 v%d：%s", fallback.number, err.Error())
	fallback.reason = reasonOf(err)
	return fallback
}

// refuseAll marks every module the blob carries as fallen back for err, leaving the others on their built-in
// versions, and returns err.
func (r *Registry) refuseAll(live map[string]*liveModule, blob exportBlob, err error) error {
	for _, p := range blob.Packages {
		if pkg, perr := ParsePackage(p.Data); perr == nil {
			live[pkg.Manifest.ID] = importFallback(pkg.Manifest.ID, err)
		}
	}
	return err
}
