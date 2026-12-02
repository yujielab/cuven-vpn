package modules

import (
	"errors"
	"fmt"
	"strings"
)

// MaxExportSize bounds the blob ModulesExportForExtension writes and ModulesImport reads.
const MaxExportSize = 32 << 20

// exportBlob is the opaque blob the app hands the tunnel extension through the keychain: the signed indexes and
// the packages of the active modules the extension uses. The extension re-verifies signatures, hashes, bounds and
// required cases, so a changed blob can make it use only versions the owner signed that pass them, or fall back to
// the built-in versions. Import keeps no state: it has no seq floor and ignores index expiry, so such a version may
// be one the user rolled back or whose index has expired.
type exportBlob struct {
	V        int            `json:"v"`
	Indexes  []exportIndex  `json:"indexes"`
	Packages []exportModule `json:"packages"`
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

// Export returns the blob for the tunnel extension: every active module the extension uses (shaper,
// exemption-guard, throttle), with the signed index that lists it. Modules on their built-in versions are left
// out, so a blob without packages means built-ins everywhere.
func (r *Registry) Export() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	blob := exportBlob{V: 1, Indexes: []exportIndex{}, Packages: []exportModule{}}
	positions := map[uint64]int{}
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
	}
	data, err := encodeJSON(blob)
	if err != nil || len(data) > MaxExportSize {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Import replaces the versions in use with the blob's packages, in memory only: each is re-verified (signature,
// hash, bounds and required cases). A module whose package fails uses its built-in version with StatusFallback
// and a notice; a module the blob does not carry uses its built-in version. An empty blob means built-ins
// everywhere. The error lists every refusal; the modules that passed are in use either way.
func (r *Registry) Import(data []byte) error {
	if IsContainerV2(data) {
		return r.importV2(data)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	live := map[string]*liveModule{}
	for _, id := range moduleOrder {
		live[id] = builtinLive(id)
	}
	defer func() {
		r.live = live
		r.applyAll()
	}()
	if len(data) == 0 {
		return nil
	}
	if len(data) > MaxExportSize {
		return ErrTooLarge.with("模块数据")
	}
	var blob exportBlob
	if err := decodeStrict(data, &blob); err != nil || blob.V != 1 {
		return ErrFormat.with("模块数据")
	}
	var problems []string
	for _, p := range blob.Packages {
		if p.Index < 0 || p.Index >= len(blob.Indexes) {
			problems = append(problems, ErrFormat.with("模块数据").Error())
			continue
		}
		index := blob.Indexes[p.Index]
		id, lm, err := r.verifyPackage(&signedPackage{index: index.Index, sig: index.Sig, container: p.Data}, "", 0, true)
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
		if err != nil {
			fallback := builtinLive(id)
			fallback.status = StatusFallback
			fallback.notice = fmt.Sprintf("已启用的版本未通过校验，已改用内置 v%d：%s", fallback.number, err.Error())
			fallback.reason = reasonOf(err)
			live[id] = fallback
			problems = append(problems, fmt.Sprintf("%s：%s", definitions[id].title, err.Error()))
			continue
		}
		live[id] = lm
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "；"))
	}
	return nil
}
