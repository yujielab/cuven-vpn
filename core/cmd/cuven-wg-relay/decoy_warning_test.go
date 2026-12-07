package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestDecoyWarningText freezes the warning (DESIGN14 P4a): operators and the
// installer documentation quote it, so a change must be deliberate.
func TestDecoyWarningText(t *testing.T) {
	const want = "warning: no decoy site is configured (-decoy-url or -decoy-dir): every request that is not an " +
		"authorized Cuven carrier gets a 404 (the persona's empty one, or the stock Go server's with " +
		"-server-persona=false) from a server that announces HTTP/3 and has no site, which an active prober can tell " +
		"apart from an ordinary website; proxy a site you control " +
		"with -decoy-url or serve one with -decoy-dir"
	if noDecoyWarning != want {
		t.Fatalf("warning changed:\n%s\nwant\n%s", noDecoyWarning, want)
	}
	for _, forbidden := range []string{"%", "\n"} {
		if strings.Contains(noDecoyWarning, forbidden) {
			t.Fatalf("warning contains %q", forbidden)
		}
	}
}

func TestDecoyWarning(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		warn bool
	}{
		"raw UDP":               {nil, false},
		"https3 without decoy":  {[]string{"-https3"}, true},
		"https3, UDP only":      {[]string{"-https3", "-tcp-decoy=false"}, true},
		"https3 with decoy URL": {[]string{"-https3", "-decoy-url", "https://www.example.com"}, false},
		"https3 with decoy dir": {[]string{"-https3", "-decoy-dir", "/srv/site"}, false},
	} {
		opts, err := parseFlags(test.args, io.Discard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := decoyWarning(opts); (got != "") != test.warn || (test.warn && got != noDecoyWarning) {
			t.Errorf("%s: decoyWarning = %q", name, got)
		}
	}
}

// lockedBuffer collects the relay's log lines from its goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRunWarnsWithoutDecoy starts HTTPS relays and checks that exactly the
// one without a decoy site logs the warning, once.
func TestRunWarnsWithoutDecoy(t *testing.T) {
	t.Setenv(keyEnvironment, "")
	t.Setenv(credentialsDirs, "")
	keyFile := writeKeyFile(t, 0o600, encodedKey(1)+"\n")
	cert, key := writeCertificate(t)
	site := t.TempDir()
	previous, flags := log.Writer(), log.Flags()
	t.Cleanup(func() { log.SetOutput(previous); log.SetFlags(flags) })
	base := []string{"-listen", "127.0.0.1:0", "-key-file", keyFile, "-https3", "-tls-cert", cert, "-tls-key", key}
	for name, test := range map[string]struct {
		args []string
		warn bool
	}{
		"no decoy":   {base, true},
		"decoy dir":  {append(append([]string(nil), base...), "-decoy-dir", site), false},
		"decoy URL":  {append(append([]string(nil), base...), "-decoy-url", "https://www.example.com"), false},
		"raw, no h3": {[]string{"-listen", "127.0.0.1:0", "-key-file", keyFile}, false},
	} {
		var out lockedBuffer
		log.SetOutput(&out)
		opts, err := parseFlags(test.args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- run(ctx, opts) }()
		select {
		case err := <-done:
			cancel()
			t.Fatalf("%s: relay stopped early: %v", name, err)
		case <-time.After(200 * time.Millisecond):
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Count(out.String(), noDecoyWarning); got != map[bool]int{true: 1, false: 0}[test.warn] {
			t.Errorf("%s: warning logged %d times in:\n%s", name, got, out.String())
		}
	}
}
