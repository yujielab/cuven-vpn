package main

import (
	"flag"
	"io"
	"strings"
	"testing"
)

// -rome-resume-buffer-kb is checked for its range.
func TestRomeResumeBufferFlag(t *testing.T) {
	for _, tc := range []struct {
		value, want string
	}{{"63", "-rome-resume-buffer-kb must be"}, {"65537", "-rome-resume-buffer-kb must be"}, {"8192", "users file"},
		{"65536", "users file"}} { // the session's and server's limits follow a per-flow buffer above their defaults
		var o romeFlags
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		o.register(fs)
		// The users file does not exist: a value in range gets as far as loading it.
		if err := fs.Parse([]string{"-rome-users", t.TempDir() + "/none", "-rome-resume-buffer-kb", tc.value}); err != nil {
			t.Fatal(err)
		}
		if _, err := o.server(true); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("-rome-resume-buffer-kb %s: %v, want %q", tc.value, err, tc.want)
		}
	}
}
