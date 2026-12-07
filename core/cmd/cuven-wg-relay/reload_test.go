package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// SIGHUP never ends the process (C A2): a subprocess whose only setup is the
// signal handler signals itself and exits 0.
func TestSIGHUPDoesNotEndTheProcess(t *testing.T) {
	if os.Getenv("CUVEN_TEST_SIGHUP") == "1" {
		notifyHangups()
		for range 3 {
			if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
				os.Exit(3)
			}
		}
		time.Sleep(200 * time.Millisecond)
		os.Exit(0)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestSIGHUPDoesNotEndTheProcess$")
	command.Env = append(os.Environ(), "CUVEN_TEST_SIGHUP=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("subprocess: %v: %s", err, output)
	}
}

func TestNotifyReady(t *testing.T) {
	t.Setenv(notifySocket, "")
	if err := sdNotify("READY=1"); err != nil {
		t.Fatalf("unset socket: %v", err)
	}
	for _, name := range []string{filepath.Join(t.TempDir(), "notify"), fmt.Sprintf("@cuven-test-%d", os.Getpid())} {
		listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(notifySocket, name)
		if err := sdNotify("READY=1"); err != nil {
			t.Fatal(err)
		}
		_ = listener.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, err := listener.Read(buf)
		listener.Close()
		if err != nil || string(buf[:n]) != "READY=1" {
			t.Fatalf("%s: got %q, %v", name, buf[:n], err)
		}
	}
	t.Setenv(notifySocket, "relative")
	if err := sdNotify("READY=1"); err == nil {
		t.Fatal("relative socket name accepted")
	}
}

// reloadFixture is a reloader over a relay key file and an enrollment key
// file in a temporary directory.
type reloadFixture struct {
	dir                 string
	keyFile, enrollFile string
	reloader            *keyReloader
	logs                *bytes.Buffer
	logsMu              sync.Mutex
}

func newReloadFixture(t *testing.T, relay, codes string) *reloadFixture {
	t.Helper()
	f := &reloadFixture{dir: t.TempDir(), logs: &bytes.Buffer{}}
	f.keyFile, f.enrollFile = filepath.Join(f.dir, "relay-keys"), filepath.Join(f.dir, "enroll-keys")
	f.write(t, f.keyFile, relay)
	f.write(t, f.enrollFile, codes)
	sources := keySources{keyFile: f.keyFile, enrollKeyFile: f.enrollFile, https: true}
	set, err := loadRelayKeys(sources)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := cuventransport.NewKeyRing(set.relay)
	if err != nil {
		t.Fatal(err)
	}
	f.reloader = newKeyReloader(sources, ring, reloadStatusPath(f.dir+":/elsewhere"))
	router, err := cuvenenroll.NewRouter(set.enroll, cuvenenroll.RouterOptions{Reload: f.reloader.reload})
	if err != nil {
		t.Fatal(err)
	}
	f.reloader.router = router
	f.reloader.logf = func(format string, args ...any) {
		f.logsMu.Lock()
		defer f.logsMu.Unlock()
		fmt.Fprintf(f.logs, format+"\n", args...)
	}
	f.reloader.started(set)
	return f
}

func (f *reloadFixture) write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *reloadFixture) status(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, reloadStatusName))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (f *reloadFixture) log() string {
	f.logsMu.Lock()
	defer f.logsMu.Unlock()
	return f.logs.String()
}

func keyLines(values ...byte) string {
	var lines strings.Builder
	for _, value := range values {
		lines.WriteString(encodedKey(value) + "\n")
	}
	return lines.String()
}

// The reload status line carries the files' digests, at startup and after a
// reload that succeeds or keeps the previous keys.
func TestReloadStatus(t *testing.T) {
	f := newReloadFixture(t, keyLines(1, 2), keyLines(7))
	want := fmt.Sprintf("v=1 gen=0 result=ok relay-keys=%s enroll-keys=%s keys=2 codes=1\n",
		sha256Hex(keyLines(1, 2)), sha256Hex(keyLines(7)))
	if got := f.status(t); got != want {
		t.Fatalf("startup status %q, want %q", got, want)
	}

	f.write(t, f.keyFile, keyLines(1, 2, 3))
	f.write(t, f.enrollFile, keyLines(7, 8))
	if err := f.reloader.reload(); err != nil {
		t.Fatal(err)
	}
	want = fmt.Sprintf("v=1 gen=1 result=ok relay-keys=%s enroll-keys=%s keys=3 codes=2\n",
		sha256Hex(keyLines(1, 2, 3)), sha256Hex(keyLines(7, 8)))
	if got := f.status(t); got != want || f.reloader.ring.Len() != 3 || f.reloader.router.Len() != 2 {
		t.Fatalf("status %q, want %q", got, want)
	}
	if !strings.Contains(f.log(), "reloaded 3 relay key(s) and 2 enrollment code(s)") {
		t.Fatalf("log %q", f.log())
	}

	// A key in both files keeps the previous keys.
	f.write(t, f.keyFile, keyLines(1, 8))
	if err := f.reloader.reload(); err == nil {
		t.Fatal("a key in both files was accepted")
	}
	want = fmt.Sprintf("v=1 gen=1 result=failed relay-keys=%s enroll-keys=%s stage=duplicate\n",
		sha256Hex(keyLines(1, 8)), sha256Hex(keyLines(7, 8)))
	if got := f.status(t); got != want || f.reloader.ring.Len() != 3 || f.reloader.router.Len() != 2 {
		t.Fatalf("status %q, want %q", got, want)
	}
	if !strings.Contains(f.log(), "reload failed: duplicate; keeping 3 relay key(s) and 2 enrollment code(s)") {
		t.Fatalf("log %q", f.log())
	}

	for name, test := range map[string]struct {
		relay, codes, stage string
	}{
		"parse": {"not a key\n", keyLines(7), stageParse},
		"empty": {"", "", stageEmpty},
		"limit": {keyLines(1), manyKeys(65), stageLimit},
	} {
		f.write(t, f.keyFile, test.relay)
		f.write(t, f.enrollFile, test.codes)
		if err := f.reloader.reload(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if got := f.status(t); !strings.HasSuffix(got, " stage="+test.stage+"\n") || !strings.HasPrefix(got, "v=1 gen=1 result=failed ") {
			t.Fatalf("%s: status %q", name, got)
		}
	}
	if err := os.Remove(f.keyFile); err != nil {
		t.Fatal(err)
	}
	if err := f.reloader.reload(); err == nil || !strings.HasPrefix(f.status(t), "v=1 gen=1 result=failed relay-keys=- ") ||
		!strings.HasSuffix(f.status(t), " stage=read\n") {
		t.Fatalf("missing file: %v, status %q", err, f.status(t))
	}
	if f.reloader.ring.Len() != 3 || f.reloader.router.Len() != 2 {
		t.Fatal("a failed reload changed the keys")
	}
	if strings.Contains(f.log(), encodedKey(1)) {
		t.Fatal("the log holds key material")
	}
}

func manyKeys(n int) string {
	var lines strings.Builder
	for i := range n {
		lines.WriteString(encodedKey(byte(100+i)) + "\n")
	}
	return lines.String()
}

// Without STATE_DIRECTORY no status file is written.
func TestReloadStatusPath(t *testing.T) {
	if reloadStatusPath("") != "" || reloadStatusPath("/var/lib/cuven-relay") != "/var/lib/cuven-relay/reload-status" ||
		reloadStatusPath("/a:/b") != "/a/reload-status" {
		t.Fatal("status path")
	}
}

// Two reloads, the first blocked after reading v2 while the file is
// rewritten to v3, end with v3 and the generation two higher (C A3).
func TestReloadRace(t *testing.T) {
	f := newReloadFixture(t, keyLines(1), keyLines(7))
	reading := make(chan struct{})
	proceed := make(chan struct{})
	var once sync.Once
	f.reloader.afterRead = func() {
		once.Do(func() {
			close(reading)
			<-proceed
		})
	}
	f.write(t, f.keyFile, keyLines(1, 2)) // v2
	first := make(chan error, 1)
	go func() { first <- f.reloader.reload() }()
	<-reading
	f.write(t, f.keyFile, keyLines(1, 2, 3)) // v3
	second := make(chan error, 1)
	go func() { second <- f.reloader.reload() }()
	time.Sleep(50 * time.Millisecond) // The second reload waits for the first.
	close(proceed)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	f.reloader.mu.Lock()
	generation := f.reloader.generation
	f.reloader.mu.Unlock()
	if generation != 2 || f.reloader.ring.Len() != 3 || !strings.Contains(f.status(t), sha256Hex(keyLines(1, 2, 3))) {
		t.Fatalf("generation %d, %d keys, status %q", generation, f.reloader.ring.Len(), f.status(t))
	}
}

// SIGHUP triggers a reload in serve mode.
func TestHangupReloads(t *testing.T) {
	f := newReloadFixture(t, keyLines(1), keyLines(7))
	signals := make(chan os.Signal, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go f.reloader.serveHangups(ctx, signals)
	f.write(t, f.keyFile, keyLines(1, 2))
	signals <- syscall.SIGHUP
	for deadline := time.Now().Add(3 * time.Second); f.reloader.ring.Len() != 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("SIGHUP did not reload")
		}
	}
}

// The relay starts with zero relay keys and one code, and not with zero of
// both or a key in both files.
func TestRunWithEnrollmentKeys(t *testing.T) {
	t.Setenv(keyEnvironment, "")
	t.Setenv(credentialsDirs, "")
	t.Setenv(stateDirectory, t.TempDir())
	t.Setenv(notifySocket, "")
	cert, key := writeCertificate(t)
	empty := writeKeyFile(t, 0o600, "")
	codes := writeKeyFile(t, 0o600, keyLines(7))
	base := []string{"-listen", "127.0.0.1:0", "-https3", "-tls-cert", cert, "-tls-key", key}
	opts, err := parseFlags(append(base, "-key-file", empty, "-enroll-key-file", codes), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, opts) }()
	select {
	case err := <-done:
		t.Fatalf("relay with one code stopped: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	status, err := os.ReadFile(filepath.Join(os.Getenv(stateDirectory), reloadStatusName))
	if err != nil || !strings.HasPrefix(string(status), "v=1 gen=0 result=ok ") || !strings.HasSuffix(string(status), " keys=0 codes=1\n") {
		t.Fatalf("status %q, %v", status, err)
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"zero of both":         {append(base, "-key-file", empty, "-enroll-key-file", empty), "no relay key and no enrollment code"},
		"key in both":          {append(base, "-key-file", codes, "-enroll-key-file", codes), "a key is both a relay key and an enrollment key"},
		"codes without h3":     {[]string{"-listen", "127.0.0.1:0", "-key-file", codes, "-enroll-key-file", codes}, "-enroll-key-file requires -https3"},
		"socket without codes": {append(base, "-key-file", codes, "-enroll-socket", "/run/x.sock"), "-enroll-socket requires -enroll-key-file"},
		"relative socket":      {append(base, "-key-file", empty, "-enroll-key-file", codes, "-enroll-socket", "x.sock"), "absolute"},
		"sessions too many":    {append(base, "-key-file", codes, "-max-sessions-per-key", "1025"), "-max-sessions-per-key must be"},
		"sessions negative":    {append(base, "-key-file", codes, "-max-sessions-per-key", "-1"), "-max-sessions-per-key must be"},
		"peers too many":       {append(base, "-key-file", codes, "-max-peers", "1025"), "-max-peers must be"},
		"peers negative":       {append(base, "-key-file", codes, "-max-peers", "-1"), "-max-peers must be"},
		"per-IP zero":          {append(base, "-key-file", codes, "-max-peers-per-ip", "0"), "-max-peers-per-ip must be"},
		"per-IP too many":      {append(base, "-key-file", codes, "-max-peers-per-ip", "1025"), "-max-peers-per-ip must be"},
	} {
		opts, err := parseFlags(test.args, io.Discard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := run(t.Context(), opts); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %v, want %q", name, err, test.want)
		}
	}
}

// The new server flags parse in serve mode only, and -max-peers 0 picks the
// default of the relay's kind.
func TestEnrollmentFlags(t *testing.T) {
	opts, err := parseFlags([]string{"-https3", "-enroll-key-file", "/etc/cuven/enroll-keys", "-enroll-socket", "/run/s.sock",
		"-max-sessions-per-key", "4", "-max-peers", "512", "-max-peers-per-ip", "16"}, io.Discard)
	if err != nil || opts.enrollKeyFile != "/etc/cuven/enroll-keys" || opts.enrollSocket != "/run/s.sock" || !opts.enrollSocketSet ||
		opts.maxSessionsPerKey != 4 || !opts.maxSessionsPerKeySet || opts.maxPeers != 512 {
		t.Fatalf("%+v, %v", opts, err)
	}
	for _, flag := range []string{"-enroll-key-file", "-enroll-socket", "-max-sessions-per-key"} {
		if _, err := parseFlags([]string{"-enroll-helper", flag, "1"}, io.Discard); err == nil ||
			!strings.Contains(err.Error(), "cannot be used with -enroll-helper") {
			t.Fatalf("%s with the helper: %v", flag, err)
		}
	}
	// -max-peers 0 is 512 with -https3 and 64 without; both start.
	t.Setenv(keyEnvironment, encodedKey(1))
	t.Setenv(credentialsDirs, "")
	t.Setenv(notifySocket, "")
	cert, key := writeCertificate(t)
	for _, args := range [][]string{
		{"-listen", "127.0.0.1:0", "-max-peers", "0"},
		{"-listen", "127.0.0.1:0", "-max-sessions-per-key", "2"}, // raw UDP applies it too (PROBE-D)
		{"-listen", "127.0.0.1:0", "-https3", "-tls-cert", cert, "-tls-key", key, "-max-peers", "0"},
		{"-listen", "127.0.0.1:0", "-https3", "-tls-cert", cert, "-tls-key", key, "-max-peers", "1024", "-max-sessions-per-key", "1024"},
	} {
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		err = run(ctx, opts)
		cancel()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
}

// TestRawSessionsPerKey (lead, PROBE-D minor c): the raw UDP default cap is 4
// with more than one key and 0 with a single shared key; an explicit
// -max-sessions-per-key always wins, 0 included.
func TestRawSessionsPerKey(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		keys int
		want int
	}{
		"per-device keys":           {nil, 3, rawSessionsDefault},
		"one shared key":            {nil, 1, 0},
		"explicit 0 with many keys": {[]string{"-max-sessions-per-key", "0"}, 3, 0},
		"explicit 2 with one key":   {[]string{"-max-sessions-per-key", "2"}, 1, 2},
		"explicit 9 with many keys": {[]string{"-max-sessions-per-key", "9"}, 5, 9},
	} {
		opts, err := parseFlags(append([]string{"-listen", "127.0.0.1:0"}, c.args...), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if got, how := rawSessionsPerKey(opts, c.keys); got != c.want || how == "" {
			t.Fatalf("%s: %d (%s), want %d", name, got, how, c.want)
		}
	}
}
