package mobileenroll

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/quiet/quiettest"
)

// TestQuietAtEveryEntry checks DESIGN13 H1: every exported entry silences the loggers (core/internal/quiet).
func TestQuietAtEveryEntry(t *testing.T) {
	quiettest.Run(t, ".", map[string]func(){
		"NewEnroller":     func() { NewEnroller() },
		"Enroller.Enroll": func() { _, _ = NewEnroller().Enroll("{}") },
		"Enroller.Cancel": func() { NewEnroller().Cancel() },
		"RomeLink":        func() { _, _ = RomeLink("") },
	})
}
