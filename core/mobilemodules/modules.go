// Package mobilemodules is the app's gomobile binding of the module registry (SPEC11 §3.3), bound into
// CuvenEnroll.xcframework next to mobileenroll, mobileexempt and mobilespeed.
//
// It holds no logic: every function calls the matching Modules… function of package mobile, which documents the JSON
// contracts. The tunnel extension calls those through CuvenCore. The app binds this package instead of ./mobile so
// that the app binary does not link the packet engine: only the registry and the payload validators are reachable
// from here (measured for darwin/arm64: 2.6 MB of Go code instead of 4.3 MB with ./mobile).
//
// Binding it into the same framework as mobileexempt matters: both then share one Go runtime, so activating the
// domain-risk or exemption-guard module changes Clean, Check, Canonical and Main of mobileexempt at once.
//
// gomobile spells the functions MobilemodulesInit, MobilemodulesList and so on.
package mobilemodules

import (
	"github.com/yujielab/cuven-vpn/core/internal/quiet"
	"github.com/yujielab/cuven-vpn/core/mobile"
)

// Init opens the module registry in dir, the app's Application Support/Modules (excluded from backup). See
// mobile.ModulesInit.
func Init(dir string) error {
	quiet.Silence()
	return mobile.ModulesInit(dir)
}

// List returns the modules and the fixed security components as JSON. See mobile.ModulesList.
func List() string {
	quiet.Silence()
	return mobile.ModulesList()
}

// CheckIndex verifies a fetched index.json and index.json.sig and returns the available versions as JSON. See
// mobile.ModulesCheckIndex.
func CheckIndex(index []byte, signature []byte) (string, error) {
	quiet.Silence()
	return mobile.ModulesCheckIndex(index, signature)
}

// Stage verifies a downloaded package against the last accepted index and its bounds, and stores it. See
// mobile.ModulesStage.
func Stage(id string, version int64, pkg []byte) error {
	quiet.Silence()
	return mobile.ModulesStage(id, version, pkg)
}

// Evaluate compares a staged version with the version in use and returns the comparison JSON. See
// mobile.ModulesEvaluate.
func Evaluate(id string, version int64) (string, error) {
	quiet.Silence()
	return mobile.ModulesEvaluate(id, version)
}

// Activate makes a staged version whose required cases pass the one in use. See mobile.ModulesActivate.
func Activate(id string, version int64) error {
	quiet.Silence()
	return mobile.ModulesActivate(id, version)
}

// Rollback returns a module to the version activated before the current one, or to its built-in version. See
// mobile.ModulesRollback.
func Rollback(id string) error {
	quiet.Silence()
	return mobile.ModulesRollback(id)
}

// History returns the update history as JSON, newest first. See mobile.ModulesHistory.
func History() string {
	quiet.Silence()
	return mobile.ModulesHistory()
}

// ExportForExtension returns the blob the app writes to the keychain for the tunnel extension. See
// mobile.ModulesExportForExtension.
func ExportForExtension() ([]byte, error) {
	quiet.Silence()
	return mobile.ModulesExportForExtension()
}

// TransferManifest returns the keychain manifest of a container written as generation gen. See
// mobile.ModulesTransferManifest.
func TransferManifest(container []byte, gen int64) (string, error) {
	quiet.Silence()
	return mobile.ModulesTransferManifest(container, gen)
}

// SourceDefault returns the base URL of index.json, index.json.sig and the packages. See mobile.ModulesSourceDefault.
func SourceDefault() string {
	quiet.Silence()
	return mobile.ModulesSourceDefault()
}

// ExperimentalList returns the catalogue of 设置 › 通用 › 实验性功能 as JSON (the app shows exactly these features).
// See mobile.ExperimentalList.
func ExperimentalList() string {
	quiet.Silence()
	return mobile.ExperimentalList()
}

// ExperimentalSet turns the 实验性功能 switches of the app process (enrollment and the relay speed test dial from
// here) to the saved configuration's, plus 对比测试's arm for the connection the app starts. See
// mobile.ExperimentalSet.
func ExperimentalSet(saved, arm, conditions string) string {
	quiet.Silence()
	return mobile.ExperimentalSet(saved, arm, conditions)
}
