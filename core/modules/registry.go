package modules

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Statuses of a module in ModulesList.
const (
	// StatusBuiltin: no module is active; the built-in version is in use.
	StatusBuiltin = "builtin"
	// StatusActive: an activated version passed verification and is in use.
	StatusActive = "active"
	// StatusFallback: the activated version failed verification when it was loaded; the built-in version is in use
	// and Notice says why.
	StatusFallback = "fallback"
)

// Reasons (ListEntry.Reason) say in one stable word why a module does not use the version it would otherwise use;
// the field is absent when there is nothing to explain. A fallback's reason is the Code of the refusal that caused
// it ("hash", "signature", "unknownKey", "bounds", "requiredCase", "incompatible", "format", "storage", …), or
// ReasonVerify. core/REGISTRY.md lists them.
const (
	// ReasonVerify: verification failed with an error that has no refusal code.
	ReasonVerify = "verify"
	// ReasonLocked: the extension started before the first unlock and could not read the module data, so it uses
	// the built-in versions (KTX).
	ReasonLocked = "locked"
	// ReasonTransfer: the module data did not reach the extension intact (KTX).
	ReasonTransfer = "transfer"
)

// reasonOf returns the reason for a fallback caused by err.
func reasonOf(err error) string {
	var refusal *Error
	if errors.As(err, &refusal) && refusal.Code != "" {
		return refusal.Code
	}
	return ReasonVerify
}

// Event kinds of the update history.
const (
	EventStaged     = "staged"
	EventActivated  = "activated"
	EventRolledBack = "rolledBack"
	EventRefused    = "refused"
	EventFallback   = "fallback"
)

const (
	maxHistory  = 200
	maxPrevious = 3
	stateFile   = "state.json"
	historyFile = "history.json"
)

// Options configure a Registry.
type Options struct {
	// Dir holds the registry's files (the accepted index, the stored packages, the state and the history). Empty
	// keeps nothing on disk; such a registry can only list, evaluate the built-ins and import.
	Dir string
	// Keys are the keys trusted to sign the index; nil selects PinnedKeys.
	Keys []TrustedKey
	// Now is the clock; nil selects time.Now.
	Now func() time.Time
	// Publish makes the registry hand the payloads in use to the consumer packages (shaping, clean, names and wg),
	// which are process-wide. Only the process's registry does.
	Publish bool
}

// Registry keeps the version of every module in use, in memory, and the staged and active packages, the last
// accepted index and the history in its directory. It is safe for concurrent use.
//
// What it stores is module data and its own state: ids, versions, seq numbers, hashes and times. It never stores
// anything about the user's traffic, sites or addresses.
type Registry struct {
	mu sync.Mutex
	// indexes caches signedIndex's results while AdmitWithFloor runs (nil otherwise): one blob may name the same
	// signed index for every package. mu is held.
	indexes map[[sha256.Size]byte]checkedIndex
	dir     string
	keys    []TrustedKey
	now     func() time.Time
	publish bool
	st      state
	history []event
	live    map[string]*liveModule
	// head is the last accepted index of the app's blob, in a registry without a directory that imported one.
	head *exportIndex
}

// state is state.json.
type state struct {
	V int `json:"v"`
	// Seq is the seq of the last accepted index, stored as index-<seq>.json and index-<seq>.sig.
	Seq uint64 `json:"seq"`
	// Active is the activated version of each module that has one.
	Active map[string]int64 `json:"active"`
	// Previous holds earlier activated versions, most recent last, for rollback.
	Previous map[string][]int64 `json:"previous"`
	// Packages are the stored packages, each with the seq of the index that vouched for it.
	Packages []packageRecord `json:"packages"`
}

type packageRecord struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
	SHA256  string `json:"sha256"`
	Seq     uint64 `json:"seq"`
	// Staged marks a package that was downloaded and not yet activated.
	Staged bool `json:"staged"`
}

// event is one history entry as stored: ids, versions and a time.
type event struct {
	ID   string    `json:"id"`
	From int64     `json:"from"`
	To   int64     `json:"to"`
	Kind string    `json:"kind"`
	At   time.Time `json:"at"`
}

// liveModule is the version of a module in use.
type liveModule struct {
	number int64
	// payload is nil for a built-in version until it is needed.
	payload any
	cases   []Case
	notes   string
	status  string
	notice  string
	// reason is ListEntry.Reason: empty, or why a fallback happened.
	reason string
	// raw holds the signed index, its signature and the package of an active version, for the export.
	raw *signedPackage
	// inflated is the active package's payload bytes, which count against the extension's total.
	inflated int
}

type signedPackage struct {
	seq                   uint64
	index, sig, container []byte
}

func newState() state {
	return state{V: 1, Active: map[string]int64{}, Previous: map[string][]int64{}, Packages: []packageRecord{}}
}

func builtinLive(id string) *liveModule {
	def := definitions[id]
	return &liveModule{number: def.builtinVersion, notes: def.notes, status: StatusBuiltin}
}

// Open returns a registry. With a directory, it creates it (0700) if needed, reads its state and re-verifies every
// active package: signature, hash, bounds and required cases. A package that fails falls back to the built-in
// version: the module reports StatusFallback with a notice for this session, a fallback event is recorded and the
// activation is dropped. With Publish, the payloads in use go to the consumer packages.
func Open(opts Options) (*Registry, error) {
	r := &Registry{dir: opts.Dir, keys: opts.Keys, now: opts.Now, publish: opts.Publish, st: newState(), live: map[string]*liveModule{}}
	if r.keys == nil {
		r.keys = PinnedKeys()
	}
	if r.now == nil {
		r.now = time.Now
	}
	for _, id := range moduleOrder {
		r.live[id] = builtinLive(id)
	}
	var storageErr error
	if r.dir != "" {
		if err := os.MkdirAll(r.dir, 0o700); err != nil {
			return nil, ErrStorage
		}
		storageErr = r.loadFiles()
		changed := false
		for _, id := range moduleOrder {
			number, ok := r.st.Active[id]
			if !ok {
				continue
			}
			lm, err := r.verifyRecord(id, number, loadCases)
			if err != nil {
				r.fallBack(id, number, err)
				changed = true
				continue
			}
			r.live[id] = lm
		}
		for id := range r.st.Active {
			if _, known := definitions[id]; !known {
				delete(r.st.Active, id)
				changed = true
			}
		}
		if changed {
			r.gc()
			if err := r.saveState(); err != nil {
				storageErr = err
			}
		}
	}
	r.applyAll()
	return r, storageErr
}

// loadFiles reads the state and the history. A missing file is an empty one; an unreadable or corrupt state is
// reset, which drops the activations (every module then uses its built-in version), and reported.
func (r *Registry) loadFiles() error {
	var problem error
	if data, err := os.ReadFile(filepath.Join(r.dir, stateFile)); err == nil {
		st := newState()
		if decodeStrict(data, &st) != nil || st.V != 1 {
			problem = ErrStorage.with("模块状态已损坏，已改用内置版本")
		} else {
			if st.Active == nil {
				st.Active = map[string]int64{}
			}
			if st.Previous == nil {
				st.Previous = map[string][]int64{}
			}
			if st.Packages == nil {
				st.Packages = []packageRecord{}
			}
			r.st = st
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		problem = ErrStorage
	}
	if data, err := os.ReadFile(filepath.Join(r.dir, historyFile)); err == nil {
		var history []event
		if decodeStrict(data, &history) == nil {
			r.history = history
		}
	}
	return problem
}

// fallBack records that the activated version number of id failed verification at load.
func (r *Registry) fallBack(id string, number int64, err error) {
	lm := builtinLive(id)
	lm.status = StatusFallback
	lm.notice = fmt.Sprintf("已启用的 v%d 未通过校验，已改用内置 v%d：%s", number, lm.number, err.Error())
	lm.reason = reasonOf(err)
	r.live[id] = lm
	delete(r.st.Active, id)
	delete(r.st.Previous, id)
	r.record(id, number, lm.number, EventFallback)
}

func (r *Registry) applyAll() {
	for _, id := range moduleOrder {
		r.apply(id)
	}
}

// apply hands the payload in use for id to its consumer package. A module superseded by an active multi-head
// module (Cuven Sulfur) is not applied: the heads are. A multi-head module that is not active re-applies the modules
// it would supersede, exactly as they are.
func (r *Registry) apply(id string) {
	if !r.publish || r.supersededBy(id) != "" {
		return
	}
	def := definitions[id]
	lm := r.live[id]
	switch {
	case lm.status == StatusActive:
		def.apply(lm.payload)
	case def.heads != nil:
		for _, legacy := range def.supersedes() {
			r.apply(legacy)
		}
	default:
		def.apply(nil)
	}
}

// supersededBy returns the id of the active multi-head module whose heads replace module id, or "".
func (r *Registry) supersededBy(id string) string {
	for _, other := range moduleOrder {
		def := definitions[other]
		if def.heads != nil && slices.Contains(def.supersedes(), id) && r.live[other] != nil && r.live[other].status == StatusActive {
			return other
		}
	}
	return ""
}

// payload returns the payload of lm, loading a built-in one on first use. A multi-head module's built-in version has
// no payload of its own: it is the payloads in use of the modules it would supersede, read afresh each time.
func (r *Registry) payload(id string, lm *liveModule) (any, error) {
	if lm.payload != nil {
		return lm.payload, nil
	}
	if id == Sulfur {
		return r.sulfurBuiltin()
	}
	payload, err := definitions[id].builtin()
	if err != nil {
		return nil, fmt.Errorf("built-in %s: %w", id, err)
	}
	lm.payload = payload
	return payload, nil
}

// sulfurBuiltin is Sulfur's built-in version: the domain-risk and throttle payloads in use.
func (r *Registry) sulfurBuiltin() (any, error) {
	names, err := r.payload(DomainRisk, r.live[DomainRisk])
	if err != nil {
		return nil, err
	}
	throttle, err := r.payload(Throttle, r.live[Throttle])
	if err != nil {
		return nil, err
	}
	return &sulfurPayload{names: names.(*clean.Reference), throttle: throttle.(wg.ThrottleParams)}, nil
}

func (r *Registry) liveVersion(id string) (*version, error) {
	lm := r.live[id]
	payload, err := r.payload(id, lm)
	if err != nil {
		return nil, err
	}
	return &version{number: lm.number, payload: payload, cases: lm.cases}, nil
}

// indexChecks counts signedIndex's verifications, for the replay test.
var indexChecks atomic.Uint64

// checkedIndex is the result of signedIndex for one index and signature.
type checkedIndex struct {
	index *Index
	err   error
}

// signedIndex checks the signature over index, then parses it: an index is never parsed before its signature is
// checked. While AdmitWithFloor runs the result is cached, so a blob naming one signed index for many packages costs
// one verification and one parse. mu is held.
func (r *Registry) signedIndex(index, sig []byte) (*Index, error) {
	var key [sha256.Size]byte
	if r.indexes != nil {
		h := sha256.New()
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(index)))
		h.Write(n[:])
		h.Write(index)
		h.Write(sig)
		h.Sum(key[:0])
		if c, ok := r.indexes[key]; ok {
			return c.index, c.err
		}
	}
	indexChecks.Add(1)
	var parsed *Index
	err := VerifySignature(r.keys, index, sig)
	if err == nil {
		parsed, err = ParseIndex(index)
	}
	if r.indexes != nil {
		r.indexes[key] = checkedIndex{parsed, err}
	}
	return parsed, err
}

// verifyPackage checks a package against a signed index: the signature by a trusted key (not the index's expiry,
// which only limits accepting new indexes), the index entry's size, hash and minCore, the package's format and
// manifest, the module's bounds and, with cases, its required cases. want is the expected id and version, or
// empty and 0 for any.
func (r *Registry) verifyPackage(sp *signedPackage, wantID string, wantNumber int64, cases caseScope) (string, *liveModule, error) {
	// The signature and the container's size and hash are checked against a signed entry before the package is
	// parsed: until then its bytes are not authenticated. A package that fails is parsed (decodeStrict's limits
	// bound that) only to name its module and to tell a format error from a hash or listing one.
	failed := func(err error) (string, *liveModule, error) {
		p, perr := ParsePackage(sp.container)
		if perr != nil {
			return wantID, nil, perr
		}
		m := p.Manifest
		if (wantID != "" && m.ID != wantID) || (wantNumber != 0 && m.Version != wantNumber) {
			return m.ID, nil, ErrFormat.with("模块包与请求的版本不符")
		}
		return m.ID, nil, err
	}
	if len(sp.container) > MaxPackageSize {
		return wantID, nil, ErrTooLarge.with("模块包")
	}
	index, err := r.signedIndex(sp.index, sp.sig)
	if err != nil {
		return failed(err)
	}
	sp.seq = index.Seq
	sum := sha256Hex(sp.container)
	var entry IndexEntry
	found := false
	for _, e := range index.Modules {
		if e.Size == int64(len(sp.container)) && e.SHA256 == sum &&
			(wantID == "" || e.ID == wantID) && (wantNumber == 0 || e.Version == wantNumber) {
			entry, found = e, true
			break
		}
	}
	if !found {
		// Not the bytes of a signed entry: a listed module and version means altered bytes (or, for a core too old
		// for it, an incompatible version), else not listed.
		p, perr := ParsePackage(sp.container)
		if perr != nil {
			return wantID, nil, perr
		}
		m := p.Manifest
		if (wantID != "" && m.ID != wantID) || (wantNumber != 0 && m.Version != wantNumber) {
			return m.ID, nil, ErrFormat.with("模块包与请求的版本不符")
		}
		if e, ok := index.entry(m.ID, m.Version); ok {
			if e.MinCore > CoreVersion {
				return m.ID, nil, ErrIncompatible
			}
			return m.ID, nil, ErrHash
		}
		return m.ID, nil, ErrNotInIndex
	}
	// Authenticated from here: the bytes are a signed entry's.
	p, err := ParsePackage(sp.container)
	if err != nil {
		return entry.ID, nil, err
	}
	m := p.Manifest
	if m.ID != entry.ID || m.Version != entry.Version {
		// The same bytes may be listed under more than one module and version: the manifest's own entry decides.
		e, ok := index.entry(m.ID, m.Version)
		if !ok || e.Size != entry.Size || e.SHA256 != entry.SHA256 ||
			(wantID != "" && m.ID != wantID) || (wantNumber != 0 && m.Version != wantNumber) {
			return entry.ID, nil, ErrFormat.with("模块包与索引不符")
		}
		entry = e
	}
	if entry.MinCore > CoreVersion {
		return m.ID, nil, ErrIncompatible
	}
	// ParsePackage refused unknown ids, so the module has a definition. A version at or below the built-in one is
	// never used in its place.
	def := definitions[m.ID]
	if m.Version <= def.builtinVersion {
		return m.ID, nil, ErrBuiltin
	}
	extension := cases == importCases
	if err := rerunProofs(def, p, extension); err != nil {
		return m.ID, nil, err
	}
	payload, err := def.loadFor(p.payload(), extension)
	if err != nil {
		return m.ID, nil, err
	}
	lm := &liveModule{number: m.Version, payload: payload, cases: p.Cases, notes: m.Notes, status: StatusActive, raw: sp, inflated: extensionPayload(def, p)}
	if cases != noCases {
		v := &version{number: m.Version, payload: payload, cases: p.Cases}
		// Both scopes skip the app-only cases.
		required := slices.DeleteFunc(requiredCases(def, v), func(c Case) bool { return !c.inExtension() })
		if blocking := failedRequired(def, v, required); len(blocking) > 0 {
			return m.ID, nil, requiredCaseError(blocking[0])
		}
	}
	return m.ID, lm, nil
}

// caseScope says which required cases a verification runs.
type caseScope int

const (
	// noCases: signature, hash, structure, bounds and proofs only (staging, evaluation of a staged version).
	noCases caseScope = iota
	// loadCases: the required cases without the app-only heavy ones, which ran once at activation on the bytes the
	// signed hash binds (ROADMAP16 decision 29): re-verification at load and rollback.
	loadCases
	// importCases: loadCases in the tunnel extension, which also decodes only the payload it uses (a multi-head
	// module's extension heads).
	importCases
)

// extensionCases is the scope of the extension's import.
const extensionCases = importCases

// verifyRecord reads and verifies the stored package of id and number.
func (r *Registry) verifyRecord(id string, number int64, cases caseScope) (*liveModule, error) {
	rec, ok := r.findRecord(id, number)
	if !ok {
		return nil, ErrNotStaged
	}
	sp, err := r.readStored(rec)
	if err != nil {
		return nil, err
	}
	_, lm, err := r.verifyPackage(sp, id, number, cases)
	return lm, err
}

// listedInLatest checks that the last accepted index, verified again, lists rec's version with the same hash.
func (r *Registry) listedInLatest(rec packageRecord) error {
	data, err := readBounded(r.path(indexFileName(r.st.Seq)), MaxIndexSize)
	if err != nil {
		return err
	}
	sig, err := readBounded(r.path(sigFileName(r.st.Seq)), MaxSignatureSize)
	if err != nil {
		return err
	}
	if err := VerifySignature(r.keys, data, sig); err != nil {
		return err
	}
	index, err := ParseIndex(data)
	if err != nil {
		return err
	}
	if index.Seq != r.st.Seq || !index.lists(rec) {
		return ErrNotInIndex
	}
	return nil
}

func (r *Registry) readStored(rec packageRecord) (*signedPackage, error) {
	container, err := readBounded(r.path(packageFileName(rec.ID, rec.Version)), MaxPackageSize)
	if err != nil {
		return nil, err
	}
	if sha256Hex(container) != rec.SHA256 {
		return nil, ErrHash
	}
	index, err := readBounded(r.path(indexFileName(rec.Seq)), MaxIndexSize)
	if err != nil {
		return nil, err
	}
	sig, err := readBounded(r.path(sigFileName(rec.Seq)), MaxSignatureSize)
	if err != nil {
		return nil, err
	}
	return &signedPackage{seq: rec.Seq, index: index, sig: sig, container: container}, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, ErrStorage.with("文件缺失")
	}
	if info.Size() > limit {
		return nil, ErrTooLarge
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) > limit {
		return nil, ErrStorage
	}
	return data, nil
}

func (r *Registry) findRecord(id string, number int64) (packageRecord, bool) {
	for _, rec := range r.st.Packages {
		if rec.ID == id && rec.Version == number {
			return rec, true
		}
	}
	return packageRecord{}, false
}

func (r *Registry) path(name string) string { return filepath.Join(r.dir, name) }

func packageFileName(id string, number int64) string {
	return "package-" + id + "-" + strconv.FormatInt(number, 10) + ".json"
}
func indexFileName(seq uint64) string { return "index-" + strconv.FormatUint(seq, 10) + ".json" }
func sigFileName(seq uint64) string   { return "index-" + strconv.FormatUint(seq, 10) + ".sig" }

// record appends a history event and saves the history.
func (r *Registry) record(id string, from, to int64, kind string) {
	r.history = append(r.history, event{ID: id, From: from, To: to, Kind: kind, At: r.now().UTC().Truncate(time.Second)})
	if len(r.history) > maxHistory {
		r.history = slices.Clone(r.history[len(r.history)-maxHistory:])
	}
	if r.dir != "" {
		if data, err := encodeJSON(r.history); err == nil {
			_ = writeFileAtomic(r.path(historyFile), data)
		}
	}
}

func (r *Registry) saveState() error {
	data, err := encodeJSON(r.st)
	if err != nil {
		return ErrStorage
	}
	return writeFileAtomic(r.path(stateFile), data)
}

// writeFileAtomic replaces path with data (mode 0600) through a temporary file and a rename.
func writeFileAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return ErrStorage
	}
	name := file.Name()
	_, werr := file.Write(data)
	cerr := file.Close()
	if werr != nil || cerr != nil || os.Chmod(name, 0o600) != nil || os.Rename(name, path) != nil {
		_ = os.Remove(name)
		return ErrStorage
	}
	return nil
}

// gc removes the packages that are neither staged, active nor kept for rollback, and the indexes no remaining
// package needs except the latest.
func (r *Registry) gc() {
	kept := r.st.Packages[:0]
	for _, rec := range r.st.Packages {
		_, known := definitions[rec.ID]
		if known && (rec.Staged || r.st.Active[rec.ID] == rec.Version || slices.Contains(r.st.Previous[rec.ID], rec.Version)) {
			kept = append(kept, rec)
			continue
		}
		_ = os.Remove(r.path(packageFileName(rec.ID, rec.Version)))
	}
	r.st.Packages = kept
	seqs := map[uint64]bool{r.st.Seq: true}
	for _, rec := range kept {
		seqs[rec.Seq] = true
	}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "index-") {
			continue
		}
		digits := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "index-"), ".json"), ".sig")
		if seq, err := strconv.ParseUint(digits, 10, 64); err == nil && !seqs[seq] {
			_ = os.Remove(r.path(name))
		}
	}
}

// IndexCheck is ModulesCheckIndex's JSON: {"seq":7,"expires":"2027-12-02T00:00:00Z","available":[{"id":"shaper",
// "version":2,"title":"…","notes":"…","size":51234,"newer":true}]}. available lists the index's entries for the
// modules this core knows and can use (minCore), in index order; newer reports a version above the one in use.
type IndexCheck struct {
	Seq       uint64      `json:"seq"`
	Expires   time.Time   `json:"expires"`
	Available []Available `json:"available"`
}

// Available is one offered version.
type Available struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Title   string `json:"title"`
	Notes   string `json:"notes"`
	Size    int64  `json:"size"`
	Newer   bool   `json:"newer"`
}

// CheckIndex verifies a fetched index and its signature (a trusted key, not expired, seq not below the last
// accepted one, and the same seq only with the same bytes) and stores it as the last accepted index. Staged
// versions that it does not list are dropped.
func (r *Registry) CheckIndex(data, signature []byte) (*IndexCheck, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == "" {
		return nil, ErrNotInitialized
	}
	index, err := VerifyIndex(r.keys, data, signature, r.now())
	if err != nil {
		return nil, err
	}
	if index.Seq < r.st.Seq {
		return nil, ErrRollback
	}
	if index.Seq == r.st.Seq {
		stored, err := os.ReadFile(r.path(indexFileName(index.Seq)))
		if err != nil || string(stored) != string(data) {
			return nil, ErrRollback.with("序号相同但内容不同")
		}
	}
	if writeFileAtomic(r.path(indexFileName(index.Seq)), data) != nil ||
		writeFileAtomic(r.path(sigFileName(index.Seq)), signature) != nil {
		return nil, ErrStorage
	}
	r.st.Seq = index.Seq
	// A staged version that the newer index no longer lists (or lists with another package) was withdrawn: it is
	// no longer staged, so gc deletes it and it is neither offered nor activated. Active and kept versions stay;
	// they were activated while an index listed them.
	for i := range r.st.Packages {
		if rec := &r.st.Packages[i]; rec.Staged && !index.lists(*rec) {
			rec.Staged = false
		}
	}
	r.gc()
	if err := r.saveState(); err != nil {
		return nil, err
	}
	check := &IndexCheck{Seq: index.Seq, Expires: index.Expires, Available: []Available{}}
	for _, e := range index.Modules {
		def, known := definitions[e.ID]
		if !known || e.MinCore > CoreVersion || e.Kind != def.kind {
			continue
		}
		check.Available = append(check.Available, Available{
			ID: e.ID, Version: e.Version, Title: e.Title, Notes: e.Notes, Size: e.Size, Newer: e.Version > r.live[e.ID].number,
		})
	}
	return check, nil
}

// Stage verifies a downloaded package against the last accepted index (which must not have expired) and the
// module's bounds, and stores it. Staging the version in use again does nothing.
func (r *Registry) Stage(id string, number int64, container []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == "" {
		return ErrNotInitialized
	}
	def, known := definitions[id]
	if !known {
		return ErrUnknownModule
	}
	if number < 1 {
		return ErrNotInIndex
	}
	if number <= def.builtinVersion {
		return ErrBuiltin
	}
	if len(container) > MaxPackageSize {
		r.record(id, r.live[id].number, number, EventRefused)
		return ErrTooLarge.with("模块包")
	}
	if r.st.Seq == 0 {
		return ErrNoIndex
	}
	if lm := r.live[id]; lm.status == StatusActive && lm.number == number {
		return nil
	}
	sp := &signedPackage{seq: r.st.Seq, container: container}
	var err error
	if sp.index, err = readBounded(r.path(indexFileName(r.st.Seq)), MaxIndexSize); err != nil {
		return err
	}
	if sp.sig, err = readBounded(r.path(sigFileName(r.st.Seq)), MaxSignatureSize); err != nil {
		return err
	}
	index, err := VerifyIndex(r.keys, sp.index, sp.sig, r.now())
	if err != nil {
		return err
	}
	entry, ok := index.entry(id, number)
	if !ok {
		return ErrNotInIndex
	}
	if entry.MinCore > CoreVersion {
		return ErrIncompatible
	}
	if _, _, err := r.verifyPackage(sp, id, number, noCases); err != nil {
		r.record(id, r.live[id].number, number, EventRefused)
		return err
	}
	digest := sha256Hex(container)
	if rec, ok := r.findRecord(id, number); ok && rec.SHA256 == digest && rec.Staged {
		return nil
	}
	if err := writeFileAtomic(r.path(packageFileName(id, number)), container); err != nil {
		return err
	}
	r.st.Packages = slices.DeleteFunc(r.st.Packages, func(rec packageRecord) bool { return rec.ID == id && rec.Version == number })
	r.st.Packages = append(r.st.Packages, packageRecord{ID: id, Version: number, SHA256: digest, Seq: r.st.Seq, Staged: true})
	if err := r.saveState(); err != nil {
		return err
	}
	r.record(id, r.live[id].number, number, EventStaged)
	return nil
}

// Evaluate compares a staged version with the version in use, or, when number is the version in use, evaluates
// that version alone.
func (r *Registry) Evaluate(id string, number int64) (*Comparison, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	def, known := definitions[id]
	if !known {
		return nil, ErrUnknownModule
	}
	live, err := r.liveVersion(id)
	if err != nil {
		return nil, err
	}
	if number == live.number {
		return compare(def, live, nil), nil
	}
	candidate, err := r.stagedVersion(id, number)
	if err != nil {
		return nil, err
	}
	return compare(def, live, candidate), nil
}

func (r *Registry) stagedVersion(id string, number int64) (*version, error) {
	if rec, ok := r.findRecord(id, number); !ok || !rec.Staged {
		return nil, ErrNotStaged
	}
	lm, err := r.verifyRecord(id, number, noCases)
	if err != nil {
		return nil, err
	}
	return &version{number: number, payload: lm.payload, cases: lm.cases}, nil
}

// Activate makes a staged, verified version the one in use, if the last accepted index still lists it and it passes
// every required case of the comparison with the version in use. The version in use before it is kept for Rollback. The tunnel extension uses it from
// its next connection, after the app exports it.
func (r *Registry) Activate(id string, number int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == "" {
		return ErrNotInitialized
	}
	def, known := definitions[id]
	if !known {
		return ErrUnknownModule
	}
	current := r.live[id]
	if current.status == StatusActive && current.number == number {
		return nil
	}
	rec, ok := r.findRecord(id, number)
	if !ok || !rec.Staged {
		return ErrNotStaged
	}
	// A version the owner withdrew by publishing a newer index without it is not activated, even though the index
	// it was downloaded under vouched for it.
	if err := r.listedInLatest(rec); err != nil {
		r.record(id, current.number, number, EventRefused)
		return err
	}
	live, err := r.liveVersion(id)
	if err != nil {
		return err
	}
	lm, err := r.verifyRecord(id, number, noCases)
	if err != nil {
		r.record(id, current.number, number, EventRefused)
		return err
	}
	if err := r.fitsExtension(id, lm); err != nil {
		r.record(id, current.number, number, EventRefused)
		return err
	}
	if blocking := compare(def, live, &version{number: number, payload: lm.payload, cases: lm.cases}).Blocking; len(blocking) > 0 {
		r.record(id, current.number, number, EventRefused)
		return requiredCaseError(blocking[0])
	}
	if previous, ok := r.st.Active[id]; ok && current.status == StatusActive {
		stack := append(slices.DeleteFunc(r.st.Previous[id], func(v int64) bool { return v == previous }), previous)
		if len(stack) > maxPrevious {
			stack = stack[len(stack)-maxPrevious:]
		}
		r.st.Previous[id] = stack
	}
	r.st.Active[id] = number
	r.st.Previous[id] = slices.DeleteFunc(r.st.Previous[id], func(v int64) bool { return v == number })
	for i := range r.st.Packages {
		if rec := &r.st.Packages[i]; rec.ID == id && rec.Version == number {
			rec.Staged = false
		}
	}
	r.gc()
	if err := r.saveState(); err != nil {
		return err
	}
	r.live[id] = lm
	r.record(id, current.number, number, EventActivated)
	r.apply(id)
	return nil
}

// Rollback returns a module to the version activated before the current one, or to the built-in version. A kept
// version that no longer verifies is skipped. The version rolled back from is deleted. Rolling back a module that
// uses its built-in version does nothing.
func (r *Registry) Rollback(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == "" {
		return ErrNotInitialized
	}
	if _, known := definitions[id]; !known {
		return ErrUnknownModule
	}
	from, ok := r.st.Active[id]
	if !ok {
		if lm := r.live[id]; lm.status == StatusFallback {
			r.live[id] = builtinLive(id)
			r.apply(id)
		}
		return nil
	}
	target := builtinLive(id)
	stack := r.st.Previous[id]
	for len(stack) > 0 {
		number := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if lm, err := r.verifyRecord(id, number, loadCases); err == nil {
			target = lm
			break
		}
	}
	r.st.Previous[id] = stack
	if target.status == StatusActive {
		r.st.Active[id] = target.number
	} else {
		delete(r.st.Active, id)
	}
	r.gc()
	if err := r.saveState(); err != nil {
		return err
	}
	r.live[id] = target
	r.record(id, from, target.number, EventRolledBack)
	r.apply(id)
	return nil
}

// ListEntry is one element of ModulesList's JSON array:
//
//	{"id":"shaper","title":"报文大小整形表","kind":"model","group":"智能模块","notes":"…",
//	 "builtinVersion":1,"activeVersion":2,"stagedVersions":[3],"status":"active","notice":""}
//
// builtinVersion is the module's own built-in version. activeVersion is the version in use (the built-in one when
// status is "builtin" or "fallback"); notice explains a fallback, and "reason", present only then, names its cause in
// one stable word (see ReasonVerify). The throttle module adds "params": its parameters in use with their allowed ranges. The fixed security
// components follow the modules with kind "fixed", status "builtin" and versions 0: their version is the app
// build. group is the row group of the security component matrix.
type ListEntry struct {
	ID             string  `json:"id"`
	Title          string  `json:"title"`
	Kind           string  `json:"kind"`
	Group          string  `json:"group"`
	Notes          string  `json:"notes"`
	BuiltinVersion int64   `json:"builtinVersion"`
	ActiveVersion  int64   `json:"activeVersion"`
	StagedVersions []int64 `json:"stagedVersions"`
	Status         string  `json:"status"`
	Notice         string  `json:"notice"`
	Reason         string  `json:"reason,omitempty"`
	Params         []Param `json:"params,omitempty"`
	// Heads are a multi-head module's parts (Cuven Sulfur) and what runs for each now; Supersedes are the modules
	// its heads replace while it is active.
	Heads      []HeadEntry `json:"heads,omitempty"`
	Supersedes []string    `json:"supersedes,omitempty"`
	// SupersededBy names the active multi-head module whose heads run in this module's place.
	SupersededBy string `json:"supersededBy,omitempty"`
}

// List returns the modules, then the fixed components.
func (r *Registry) List() []ListEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ListEntry, 0, len(moduleOrder)+len(fixedComponents))
	for _, id := range moduleOrder {
		def, lm := definitions[id], r.live[id]
		entry := ListEntry{
			ID: id, Title: def.title, Kind: def.kind, Group: GroupModules, Notes: lm.notes,
			BuiltinVersion: def.builtinVersion, ActiveVersion: lm.number, StagedVersions: []int64{},
			Status: lm.status, Notice: lm.notice, Reason: lm.reason,
		}
		for _, rec := range r.st.Packages {
			if rec.ID == id && rec.Staged {
				entry.StagedVersions = append(entry.StagedVersions, rec.Version)
			}
		}
		slices.Sort(entry.StagedVersions)
		// A version the last accepted index no longer lists stays active here (it was activated while listed), but
		// the tunnel extension refuses it and uses the built-in version: say so.
		if lm.status == StatusActive && r.dir != "" && r.st.Seq > 0 {
			if rec, ok := r.findRecord(id, lm.number); ok {
				switch err := r.listedInLatest(rec); {
				case err == nil:
				case errors.Is(err, ErrNotInIndex):
					entry.Notice = fmt.Sprintf("新的更新索引已撤回 v%d：连接时改用内置 v%d，请恢复内置版本或启用新版本", lm.number, def.builtinVersion)
					entry.Reason = ErrNotInIndex.Code
				default:
					// The stored index cannot be read or verified now: that says nothing about withdrawal.
					entry.Notice = "无法读取已接受的更新索引，更新索引恢复前无法确认这个版本"
					entry.Reason = reasonOf(err)
				}
			}
		}
		if id == Throttle {
			if payload, err := r.payload(id, lm); err == nil {
				entry.Params = throttleParams(payload.(wg.ThrottleParams))
			}
		}
		if def.heads != nil {
			entry.Supersedes = def.supersedes()
			for _, h := range def.heads {
				he := HeadEntry{ID: h.id, Job: h.job, Site: h.site, Module: id, Version: lm.number}
				if lm.status != StatusActive {
					he.Module, he.Version = h.legacy, r.live[h.legacy].number
				}
				entry.Heads = append(entry.Heads, he)
			}
		}
		entry.SupersededBy = r.supersededBy(id)
		out = append(out, entry)
	}
	for _, c := range fixedComponents {
		out = append(out, ListEntry{
			ID: c.id, Title: c.title, Kind: KindFixed, Group: c.group, Notes: c.notes,
			StagedVersions: []int64{}, Status: StatusBuiltin,
		})
	}
	return out
}

// Event is one element of ModulesHistory's JSON array, newest first:
// {"id":"shaper","title":"报文大小整形表","from":1,"to":2,"kind":"activated","at":"2026-12-02T12:48:00Z"}.
// kind is "staged", "activated", "rolledBack", "refused" or "fallback"; from is the version in use before the
// event and to the version concerned (for a fallback, the built-in version).
type Event struct {
	ID    string    `json:"id"`
	Title string    `json:"title"`
	From  int64     `json:"from"`
	To    int64     `json:"to"`
	Kind  string    `json:"kind"`
	At    time.Time `json:"at"`
}

// History returns the update history, newest first.
func (r *Registry) History() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Event, 0, len(r.history))
	for i := len(r.history) - 1; i >= 0; i-- {
		e := r.history[i]
		title := e.ID
		if def, ok := definitions[e.ID]; ok {
			title = def.title
		}
		out = append(out, Event{ID: e.ID, Title: title, From: e.From, To: e.To, Kind: e.Kind, At: e.At})
	}
	return out
}
