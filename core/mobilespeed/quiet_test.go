package mobilespeed

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/quiet/quiettest"
)

// TestQuietAtEveryEntry checks DESIGN13 H1: every exported entry silences the loggers (core/internal/quiet).
func TestQuietAtEveryEntry(t *testing.T) {
	quiettest.Run(t, ".", map[string]func(){
		"NewRelaySpeedTest":       func() { NewRelaySpeedTest() },
		"RelaySpeedTest.Start":    func() { _ = NewRelaySpeedTest().Start("{}") },
		"RelaySpeedTest.Snapshot": func() { NewRelaySpeedTest().Snapshot() },
		"RelaySpeedTest.Stop":     func() { NewRelaySpeedTest().Stop() },
	})
}
