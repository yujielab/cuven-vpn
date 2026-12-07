package mobilerome

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/quiet/quiettest"
)

// TestQuietAtEveryEntry checks DESIGN13 H1: every exported entry silences the loggers (core/internal/quiet).
func TestQuietAtEveryEntry(t *testing.T) {
	quiettest.Run(t, ".", map[string]func(){
		"LinkSummary": func() { _, _ = LinkSummary("") },
	})
}
