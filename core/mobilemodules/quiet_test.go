package mobilemodules

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/quiet/quiettest"
)

// TestQuietAtEveryEntry checks DESIGN13 H1: every exported entry silences the loggers (core/internal/quiet). The
// calls refuse unknown modules, so the process registry is left as it was.
func TestQuietAtEveryEntry(t *testing.T) {
	quiettest.Run(t, ".", map[string]func(){
		"Init":               func() { _ = Init("") },
		"List":               func() { List() },
		"CheckIndex":         func() { _, _ = CheckIndex(nil, nil) },
		"Stage":              func() { _ = Stage("no-such-module", 2, nil) },
		"Evaluate":           func() { _, _ = Evaluate("no-such-module", 1) },
		"Activate":           func() { _ = Activate("no-such-module", 2) },
		"Rollback":           func() { _ = Rollback("no-such-module") },
		"History":            func() { History() },
		"ExportForExtension": func() { _, _ = ExportForExtension() },
		"SourceDefault":      func() { SourceDefault() },
		"TransferManifest":   func() { _, _ = TransferManifest(nil, 1) },
		"ExperimentalList":   func() { ExperimentalList() },
		"ExperimentalSet":    func() { ExperimentalSet("", "", "") },
	})
}
