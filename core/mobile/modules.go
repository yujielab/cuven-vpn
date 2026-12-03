package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"runtime/debug"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/modules"
)

// Modules: signed, versioned data packages for the replaceable security components and neural networks (SPEC11
// §3, package core/modules). The app checks for updates only when the user taps 检查更新, stages and evaluates a
// package, activates it, and hands the active modules to the tunnel extension through the keychain
// (ModulesExportForExtension); the extension re-verifies them before the engine starts (ModulesImport). Every call
// is safe from any thread. Refusals are errors whose text is a short Chinese sentence the app can show.
//
// The process has one module registry. Until ModulesInit, it holds the built-in versions only. Its payloads are what
// the engine and the exemption code use: the shaper for the experimental neural shaping (StartWireGuard's shaping
// 1; a failed module falls back to the built-in model and never to unshaped traffic), the throttle parameters for
// tunnels opened from then on, the exemption guard for rule checks and matching, and the domain-risk model for
// capture cleaning.

var (
	modulesMu       sync.Mutex
	modulesRegistry *modules.Registry
	// modulesKeys and modulesNow let tests trust their own signing key and fix the clock; nil keys select the keys
	// pinned in core/modules.
	modulesKeys []modules.TrustedKey
	modulesNow  = time.Now
)

var errModulesDir = errors.New("模块目录无效")

func modulesOptions(dir string) modules.Options {
	return modules.Options{Dir: dir, Keys: modulesKeys, Now: func() time.Time { return modulesNow() }, Publish: true}
}

// currentModules returns the process registry, creating an in-memory one of built-ins on first use.
func currentModules() *modules.Registry {
	modulesMu.Lock()
	defer modulesMu.Unlock()
	if modulesRegistry == nil {
		// Without a directory Open cannot fail.
		modulesRegistry, _ = modules.Open(modulesOptions(""))
	}
	return modulesRegistry
}

// ModulesInit opens the module registry in dir, a directory the caller owns: the app's Application
// Support/Modules (excluded from backup), or a temporary directory in the extension. It re-verifies every active
// module (signature, hash, bounds and required cases); one that fails falls back to its built-in version, which
// ModulesList reports with status "fallback" and a notice. It returns an error when the directory cannot be used,
// or when its state was unreadable and was reset to built-ins (the registry is in place either way, except for an
// unusable directory).
func ModulesInit(dir string) error {
	quiet()
	if dir == "" {
		return errModulesDir
	}
	r, err := modules.Open(modulesOptions(dir))
	if r == nil {
		return err
	}
	modulesMu.Lock()
	modulesRegistry = r
	modulesMu.Unlock()
	return err
}

func marshalJSON(v any, fallback string) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fallback
	}
	return string(data)
}

// ModulesList returns the modules and the fixed security components as a JSON array:
//
//	[{"id":"shaper","title":"神经网络流量整形模型","kind":"model","group":"智能模块","notes":"…",
//	  "builtinVersion":1,"activeVersion":2,"stagedVersions":[3],"status":"active","notice":""},
//	 …,
//	 {"id":"throttle",…,"kind":"params",…,"params":[{"key":"suspectLoss","title":"可疑丢包率","value":2,"min":1,
//	  "max":10,"unit":"%"},…]},
//	 {"id":"certificate-pinning","title":"证书固定","kind":"fixed","group":"传输加密","notes":"…",
//	  "builtinVersion":0,"activeVersion":0,"stagedVersions":[],"status":"builtin","notice":""},…]
//
// The four modules come first, in the order shaper, domain-risk, exemption-guard, throttle (the order keys of
// core/REGISTRY.md); kind is "model", "ruleset" or "params"; builtinVersion is the module's own built-in version;
// status is "builtin", "active" or "fallback"; activeVersion is the version in use (the built-in one unless status is
// "active"); notice explains a fallback, and "reason", present only then, names its cause in one stable word (the
// refusal's code, such as "hash", "signature", "bounds" or "requiredCase", or "verify"; "locked" and "transfer" are
// reserved for the extension's module transfer). The eight fixed components follow with kind
// "fixed": their version is the app build. group is the row group of the security component matrix (传输加密, 防泄漏,
// 隐私, 智能模块). Only the throttle module has "params": its parameters in use with their allowed ranges.
func ModulesList() string {
	quiet()
	return marshalJSON(currentModules().List(), "[]")
}

// ModulesCheckIndex verifies a fetched index.json and index.json.sig: signed by a pinned key, not expired, and a
// seq not below the last accepted one. It stores the index as the last accepted one and returns
//
//	{"seq":7,"expires":"2027-12-02T00:00:00Z","available":[{"id":"shaper","version":2,"title":"…","notes":"…",
//	 "size":51234,"newer":true}]}
//
// available lists the index's versions of the modules this app knows and can use, in index order; newer marks a
// version above the one in use. The published version 1 of a module is the built-in one, so it is never newer.
func ModulesCheckIndex(index []byte, signature []byte) (string, error) {
	quiet()
	check, err := currentModules().CheckIndex(bytes.Clone(index), bytes.Clone(signature))
	if err != nil {
		return "", err
	}
	return marshalJSON(check, `{"seq":0,"available":[]}`), nil
}

// ModulesStage verifies a downloaded package against the last accepted index (size and SHA-256 of the signed entry,
// index not expired) and the module's bounds, and stores it in the module directory. It records a "staged" event,
// or a "refused" one when the package fails.
func ModulesStage(id string, version int64, pkg []byte) error {
	quiet()
	return currentModules().Stage(id, version, bytes.Clone(pkg))
}

// ModulesEvaluate compares a staged version with the version in use and returns the comparison:
//
//	{"id":"domain-risk","title":"域名风险模型",
//	 "live":{"version":1,"label":"v1 · 使用中","passed":4,"total":8,"avgScore":0.63},
//	 "candidate":{"version":2,"label":"v2 · 候选","passed":6,"total":8,"avgScore":0.8},
//	 "deltaPoints":25,
//	 "cases":[{"name":"…","input":"…","required":true,"live":{"pass":false,"score":0.42,"output":"…"},
//	           "candidate":{"pass":true,"score":0.91,"output":"…"},"change":"fixed"}],
//	 "blocking":["必需用例「…」未通过"]}
//
// The cases are the union of the app's built-in cases for the module type, the candidate's and the live version's.
// change is "fixed", "regressed", "unchanged-pass" or "unchanged-fail". blocking lists the required cases the
// candidate fails; activation is refused while it is not empty. With version equal to the version in use, it
// evaluates that version alone: "candidate" and every case's "candidate" and "change" are absent and deltaPoints is
// 0.
func ModulesEvaluate(id string, version int64) (string, error) {
	quiet()
	cmp, err := currentModules().Evaluate(id, version)
	if err != nil {
		return "", err
	}
	return marshalJSON(cmp, `{"cases":[],"blocking":[]}`), nil
}

// ModulesActivate makes a staged, verified version the one in use, if every required case of its comparison
// passes; the version in use before it is kept for ModulesRollback. The app uses it at once (domain-risk,
// exemption-guard); the tunnel extension uses it from its next connection, after the app writes
// ModulesExportForExtension to the keychain.
func ModulesActivate(id string, version int64) error {
	quiet()
	return currentModules().Activate(id, version)
}

// ModulesRollback returns a module to the version activated before the current one, or to its built-in version,
// and deletes the version it leaves. It does nothing for a module on its built-in version.
func ModulesRollback(id string) error {
	quiet()
	return currentModules().Rollback(id)
}

// ModulesHistory returns the update history, newest first, as a JSON array:
//
//	[{"id":"shaper","title":"神经网络流量整形模型","from":1,"to":2,"kind":"activated","at":"2026-12-02T12:48:00Z"}]
//
// kind is "staged", "activated", "rolledBack", "refused" or "fallback"; from is the version in use before the
// event and to the version concerned. The history is kept in the module directory (ids, versions and times only;
// at most 200 events).
func ModulesHistory() string {
	quiet()
	return marshalJSON(currentModules().History(), "[]")
}

// ModulesExportForExtension returns the opaque blob for the tunnel extension: a KTX container (CVMX2) of the signed
// indexes and the packages of every active module the extension uses. A container without packages means built-ins
// everywhere. The app writes it with ModulesTransferManifest in chunks (DESIGN13 §3.12).
func ModulesExportForExtension() ([]byte, error) {
	quiet()
	return currentModules().ExportV2()
}

// ModulesTransferManifest returns the JSON manifest the app writes next to the container's 16 KiB chunks in one
// keychain slot, as generation gen: every chunk's SHA-256, the total SHA-256, the size and the index seq.
func ModulesTransferManifest(container []byte, gen int64) (string, error) {
	quiet()
	m, err := modules.NewTransferManifest(container, uint64(gen))
	if err != nil {
		return "", err
	}
	data, err := modules.EncodeTransferManifest(m)
	return string(data), err
}

var modulesReceiver struct {
	sync.Mutex
	rc *modules.Receiver
}

// ModulesImportBegin starts reading a container from the keychain in the extension: it checks the slot's manifest
// before anything is allocated. ModulesImportChunk then takes the chunks in order and ModulesImportCommit imports.
func ModulesImportBegin(manifest []byte) error {
	quiet()
	rc, err := modules.NewReceiver(manifest)
	modulesReceiver.Lock()
	modulesReceiver.rc = rc
	modulesReceiver.Unlock()
	return err
}

// ModulesImportChunk adds the next chunk, checking its SHA-256. After a refusal the transfer is dead; start again
// from head with ModulesImportBegin.
func ModulesImportChunk(chunk []byte) error {
	quiet()
	modulesReceiver.Lock()
	defer modulesReceiver.Unlock()
	if modulesReceiver.rc == nil {
		return modules.ErrFormat
	}
	return modulesReceiver.rc.Add(bytes.Clone(chunk))
}

// ModulesImportCommit checks the total SHA-256 and imports the container as ModulesImportWithFloor does, with the
// same floor (the value it, or ModulesImportWithFloor, returned at the extension's previous start; 0 the first time),
// then returns the transfer's memory to the system before the engine starts. It returns the floor to keep, which
// never decreases; a transfer that did not complete imports nothing and returns floor unchanged, and the caller
// retries from the head slot or calls ModulesImportUnavailable.
func ModulesImportCommit(floor int64) (int64, error) {
	quiet()
	floor = max(floor, 0)
	modulesReceiver.Lock()
	rc := modulesReceiver.rc
	modulesReceiver.rc = nil
	modulesReceiver.Unlock()
	defer debug.FreeOSMemory()
	if rc == nil {
		return floor, modules.ErrFormat
	}
	container, err := rc.Container()
	if err != nil {
		return floor, err
	}
	return importWithFloor(container, floor)
}

// ModulesImportUnavailable puts the modules on their built-in versions when the extension could not read them:
// reason "locked" (started before the first unlock) or "transfer" (no intact copy after the retries).
func ModulesImportUnavailable(reason string) {
	quiet()
	modulesReceiver.Lock()
	modulesReceiver.rc = nil
	modulesReceiver.Unlock()
	currentModules().ImportUnavailable(reason)
}

// ModulesImport replaces the modules in use with those in blob, before the engine starts. It re-verifies each
// package's signature, hash, bounds and required cases, in memory only: a changed or untrusted package makes that
// module fall back to its built-in version (ModulesList reports "fallback" with a notice), and a module the blob does
// not carry uses its built-in version. An empty blob means built-ins everywhere. The error lists the refusals; the
// modules that passed are in use either way.
func ModulesImport(blob []byte) error {
	quiet()
	return currentModules().Import(bytes.Clone(blob))
}

// ModulesImportWithFloor is ModulesImport with the extension's anti-rollback floor (N8a): floor is the value this
// function returned at the extension's previous start (0 the first time), which the extension keeps in its own
// storage, never in the keychain item the blob travels in. A blob older than floor (its signed head index has a
// lower seq) is refused whole: every module it carries uses its built-in version, with reason "rollback". It returns
// the floor to keep from now on, which never decreases; a negative floor counts as 0.
func ModulesImportWithFloor(blob []byte, floor int64) (int64, error) {
	quiet()
	return importWithFloor(bytes.Clone(blob), max(floor, 0))
}

// importWithFloor imports data (owned by the caller) with floor ≥ 0 and returns the next floor.
func importWithFloor(data []byte, floor int64) (int64, error) {
	next, err := currentModules().ImportWithFloor(data, uint64(floor))
	if next > math.MaxInt64 {
		next = math.MaxInt64
	}
	return int64(next), err
}

// ModulesSourceDefault returns the base URL of index.json, index.json.sig and the packages.
func ModulesSourceDefault() string {
	quiet()
	return modules.SourceDefault
}
