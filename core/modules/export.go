package modules

import (
	"errors"
	"fmt"
	"strings"
)

// MaxExportSize bounds the blob ModulesExportForExtension writes, and MaxImportSize the blob the extension decodes:
// a legitimate blob holds at most ExtensionTotalInflated of payload, base64-encoded in JSON (4/3), plus its indexes,
// so 8 MiB is a ceiling no honest blob reaches and a rewritten keychain item cannot make the extension decode more.
const (
	MaxExportSize = 8 << 20
	MaxImportSize = MaxExportSize
)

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

// ImportWithFloor replaces the versions in use with the blob's packages, in memory only. It decodes the blob and
// hands its head and packages to AdmitWithFloor, which says what is checked and what floor is returned. A CVMX2
// container (KTX, export_v2.go) is decoded by importV2 and admitted the same way. A blob larger than MaxImportSize is
// refused before it is decoded.
func (r *Registry) ImportWithFloor(data []byte, floor uint64) (uint64, error) {
	if len(data) == 0 {
		return r.AdmitWithFloor(nil, nil, floor)
	}
	if IsContainerV2(data) {
		return r.importV2(data, floor)
	}
	if len(data) > MaxImportSize {
		r.AdmitWithFloor(nil, nil, floor) // built-ins everywhere
		return floor, ErrTooLarge.with("模块数据")
	}
	var blob exportBlob
	if err := decodeStrict(data, &blob); err != nil || blob.V != 1 {
		r.AdmitWithFloor(nil, nil, floor)
		return floor, ErrFormat.with("模块数据")
	}
	var head *SignedIndex
	if blob.Head != nil {
		head = &SignedIndex{Index: blob.Head.Index, Sig: blob.Head.Sig}
	}
	packages := make([]ImportPackage, 0, len(blob.Packages))
	for _, p := range blob.Packages {
		if p.Index < 0 || p.Index >= len(blob.Indexes) {
			r.AdmitWithFloor(nil, nil, floor)
			return floor, ErrFormat.with("模块数据")
		}
		index := blob.Indexes[p.Index]
		packages = append(packages, ImportPackage{Index: SignedIndex{Index: index.Index, Sig: index.Sig}, Data: p.Data})
	}
	return r.AdmitWithFloor(head, packages, floor)
}

// SignedIndex is an index and its detached signature, as the registry stores them.
type SignedIndex struct {
	Index, Sig []byte
}

// ImportPackage is one package for the extension, with the signed index that lists it.
type ImportPackage struct {
	Index SignedIndex
	Data  []byte
	// id names the module when a transfer format already knows it (KTX); failed, when set, is why that format
	// could not rebuild the package (over the total, a delta against another base). A failed package falls back
	// like one that fails verification, in its place in the order, and still counts for the head and floor checks.
	id     string
	failed error
}

// AdmitWithFloor is the extension's admission of module packages, shared by every transfer format (the v1 blob and
// KTX): it replaces the versions in use with packages, in memory only, under these rules.
//
//   - head is the app's last accepted index, signed. With a head: it must verify, no package's index may be newer
//     than it, and every package must be listed in it (same id, version and hash), else that package falls back
//     (reason "notInIndex"). The blob's seq is the head's.
//   - Without a head (a blob written before N8a): with floor 0 the packages are admitted as before and the floor
//     stays 0; with floor > 0 and any package, everything is refused (reason "rollback"), since a headless blob could
//     carry withdrawn versions. A headless blob never raises the floor.
//   - A seq below floor refuses everything (reason "rollback"); the floor returned is then floor unchanged.
//   - Each package is verified: signature, hash, structure, bounds, proofs and the required cases that run in the
//     extension (app-only cases are skipped, decision 29); the inflated total stays within ExtensionTotalInflated.
//   - A module whose package fails uses its built-in version with StatusFallback and a reason; a module without a
//     package uses its built-in version. No package at all means built-ins everywhere, whatever the floor.
//
// It returns the floor to keep from now on: max(floor, the head's seq), or floor unchanged. The error lists every
// refusal; the modules that passed are in use either way.
func (r *Registry) AdmitWithFloor(head *SignedIndex, packages []ImportPackage, floor uint64) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	live := map[string]*liveModule{}
	for _, id := range moduleOrder {
		live[id] = builtinLive(id)
	}
	var kept *exportIndex
	defer func() {
		r.live = live
		r.head = kept
		r.applyAll()
	}()
	if len(packages) == 0 {
		// Built-ins everywhere; a valid head still raises the floor.
		if head != nil {
			// The signature first: only owner-signed index JSON is ever decoded.
			if VerifySignature(r.keys, head.Index, head.Sig) == nil {
				if parsed, err := ParseIndex(head.Index); err == nil {
					kept = &exportIndex{Index: head.Index, Sig: head.Sig}
					return max(floor, parsed.Seq), nil
				}
			}
		}
		return floor, nil
	}
	var seq uint64
	var listed *Index
	if head == nil {
		if floor > 0 {
			return floor, r.refuseAll(live, packages, ErrRollback.with("模块数据没有头部索引"))
		}
	} else {
		if VerifySignature(r.keys, head.Index, head.Sig) != nil {
			return floor, r.refuseAll(live, packages, ErrSignature.with("模块数据的头部索引"))
		}
		parsed, err := ParseIndex(head.Index)
		if err != nil {
			return floor, r.refuseAll(live, packages, ErrSignature.with("模块数据的头部索引"))
		}
		for _, p := range packages {
			if VerifySignature(r.keys, p.Index.Index, p.Index.Sig) != nil {
				continue // the package fails on its own below
			}
			if idx, err := ParseIndex(p.Index.Index); err == nil && idx.Seq > parsed.Seq {
				return floor, r.refuseAll(live, packages, ErrRollback.with("模块数据的索引晚于其头部"))
			}
		}
		if parsed.Seq < floor {
			return floor, r.refuseAll(live, packages, ErrRollback.with("模块数据比扩展已用过的旧"))
		}
		seq, listed = parsed.Seq, parsed
	}
	var problems []string
	inflated := 0
	for _, p := range packages {
		var id string
		var lm *liveModule
		var err error
		if p.failed != nil {
			id, err = p.id, p.failed
		} else {
			id, lm, err = r.verifyPackage(&signedPackage{index: p.Index.Index, sig: p.Index.Sig, container: p.Data}, "", 0, extensionCases)
		}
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
	if head != nil {
		kept = &exportIndex{Index: head.Index, Sig: head.Sig}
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

// refuseAll marks every module the packages carry as fallen back for err, leaving the others on their built-in
// versions, and returns err. The packages are parsed only to name their modules; nothing in them is used.
func (r *Registry) refuseAll(live map[string]*liveModule, packages []ImportPackage, err error) error {
	for _, p := range packages {
		// A transfer format names the module (KTX); only a v1 package is parsed to find it.
		id := p.id
		if id == "" {
			if pkg, perr := ParsePackage(p.Data); perr == nil {
				id = pkg.Manifest.ID
			}
		}
		if _, known := definitions[id]; known {
			live[id] = importFallback(id, err)
		}
	}
	return err
}
