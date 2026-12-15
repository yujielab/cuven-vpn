package main

import (
	"flag"
	"io"
	"os"
	"runtime/debug"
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

// Fix-check MINOR: without -rome-resume-total-mb the server sizes the resume budget for the host (a quarter of
// GOMEMLIMIT here) instead of the flag defaulting to 256 MiB.
func TestRomeResumeTotalDefault(t *testing.T) {
	users := t.TempDir() + "/rome-users"
	if err := os.WriteFile(users, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := debug.SetMemoryLimit(512 << 20)
	defer debug.SetMemoryLimit(old)
	for _, tc := range []struct {
		args []string
		want int
	}{{nil, 128 << 20}, {[]string{"-rome-resume-total-mb", "300"}, 300 << 20}} {
		var o romeFlags
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		o.register(fs)
		if err := fs.Parse(append([]string{"-rome-users", users}, tc.args...)); err != nil {
			t.Fatal(err)
		}
		server, err := o.server(true)
		if err != nil {
			t.Fatal(err)
		}
		if got := server.ResumeTotalBuffer(); got != tc.want {
			t.Errorf("%v: resume total %d MiB, want %d MiB", tc.args, got>>20, tc.want>>20)
		}
	}
}

// -rome-quic-cc takes romecc's senders, losstol among them, and nothing else.
func TestRomeQUICCCFlag(t *testing.T) {
	users := t.TempDir() + "/rome-users"
	if err := os.WriteFile(users, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value string
		ok    bool
	}{{"bbrq", true}, {"bbr1", true}, {"newreno", true}, {"losstol", true}, {"brutal", false}, {"", false}} {
		var o romeFlags
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		o.register(fs)
		if err := fs.Parse([]string{"-rome-users", users, "-rome-quic-cc", tc.value}); err != nil {
			t.Fatal(err)
		}
		_, err := o.server(true)
		if tc.ok != (err == nil) || (!tc.ok && !strings.Contains(err.Error(), "-rome-quic-cc must be")) {
			t.Errorf("-rome-quic-cc %q: %v, want ok=%v", tc.value, err, tc.ok)
		}
	}
}
