package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll/store"
)

// enrollVectors is core/cuvenenroll/testdata/vectors.json.
type enrollVectors map[string]string

func loadEnrollVectors(t *testing.T) enrollVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "cuvenenroll", "testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v enrollVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v enrollVectors) bytes(t *testing.T, name string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(v[name])
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// request is the vector's helper request.
func (v enrollVectors) request(t *testing.T) cuvenenroll.HelperRequest {
	t.Helper()
	var kid [8]byte
	if _, err := hex.Decode(kid[:], []byte(v["kid"])); err != nil {
		t.Fatal(err)
	}
	return cuvenenroll.HelperRequest{KID: kid, X: v.bytes(t, "ekmProof"), DK: v.bytes(t, "devicePublicKey"), Model: v["model"], Proof: v["proof"]}
}

// testWG is the interface wg-cuven in memory.
type testWG struct {
	mu    sync.Mutex
	up    bool
	peers map[string]bool
	syncs int
}

func (w *testWG) Up(context.Context) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.up, nil
}

func (w *testWG) SyncConf(_ context.Context, stripped []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.syncs++
	w.peers = map[string]bool{}
	for line := range strings.Lines(string(stripped)) {
		if key, ok := strings.CutPrefix(strings.TrimSpace(line), "PublicKey = "); ok {
			w.peers[key] = true
		}
	}
	return nil
}

func (w *testWG) AllowedIPs(context.Context) ([]netip.Prefix, error) { return nil, nil }

func (w *testWG) LatestHandshakes(context.Context) (map[string]time.Time, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	handshakes := map[string]time.Time{}
	for key := range w.peers {
		handshakes[key] = time.Unix(1_760_000_000, 0)
	}
	return handshakes, nil
}

var enrollTestNow = time.Date(2026, 12, 1, 18, 40, 0, 0, time.UTC)

// enrollRoot installs a server below a temporary root: the vector's server
// key and code "family" (the vector's code secret, open, max 5, 7 days).
func enrollRoot(t *testing.T, v enrollVectors) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"etc/cuven", "etc/wireguard"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := cuvenenroll.DeriveCode(v.bytes(t, "codeSecret"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"etc/wireguard/wg-cuven.conf": "# Managed by Cuven\n[Interface]\nPrivateKey = " + v["serverPrivateKey"] +
			"\nAddress = 10.66.66.1/24, fd66:66::1/64\nListenPort = 51820\nPostUp = /usr/local/sbin/cuvenctl firewall-up\n",
		"etc/cuven/codes": "# Cuven Solomon multi-device codes: name state max used until created secret\n" +
			"family\topen\t5\t0\t2026-12-08T18:40:00Z\t2026-12-01T18:40:00Z\t" + v["codeSecret"] + "\n",
		"etc/cuven/enroll-keys": "# Cuven Solomon enrollment keys, managed by cuvenctl: <key> # <code>\n" +
			base64.StdEncoding.EncodeToString(keys.RelayKey) + " # family\n",
		"etc/cuven/relay-keys": "# Cuven relay keys, one per client, managed by cuvenctl: <key> # <client name>\n",
		"etc/cuven/clients":    "# Cuven clients (name, WireGuard public key, IPv4, IPv6, added). Client private keys are not stored.\n",
		"etc/cuven/revoked":    "# Cuven Solomon revoked device keys: pubkey code name revoked-at\n",
		"etc/cuven/lock":       "",
		"etc/passwd":           fmt.Sprintf("root:x:0:0::/root:/bin/sh\ncuven-relay:x:%d:%d::/nonexistent:/usr/sbin/nologin\n", os.Getuid()+1000, os.Getgid()+1000),
		"etc/group":            fmt.Sprintf("cuven-relay:x:%d:\n", os.Getgid()),
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// snapshotFiles returns every file below root/etc.
func snapshotFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(filepath.Join(root, "etc"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func sameSnapshot(t *testing.T, root string, before map[string]string, context string) {
	t.Helper()
	after := snapshotFiles(t, root)
	if len(after) != len(before) {
		t.Fatalf("%s: %d files instead of %d", context, len(after), len(before))
	}
	for path, content := range before {
		if after[path] != content {
			t.Fatalf("%s: %s changed", context, path)
		}
	}
}

// helperExchange sends input to a helper connection and returns its answer
// and its journal line.
func helperExchange(t *testing.T, env helperEnv, input []byte) (answer, journal string, err error) {
	t.Helper()
	fds, sysErr := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if sysErr != nil {
		t.Fatal(sysErr)
	}
	serverFile, clientFile := os.NewFile(uintptr(fds[0]), "helper"), os.NewFile(uintptr(fds[1]), "relay")
	defer clientFile.Close()
	conn, sysErr := net.FileConn(serverFile)
	serverFile.Close()
	if sysErr != nil {
		t.Fatal(sysErr)
	}
	var log bytes.Buffer
	env.journal = &log
	done := make(chan error, 1)
	go func() { done <- serveHelper(context.Background(), conn.(*net.UnixConn), env) }()
	// A helper that refuses the peer, or stops reading an oversized frame, may close its end
	// before the write completes: the write then fails with EPIPE or ECONNRESET, and the answer
	// (none) and serveHelper's error are what the caller checks.
	if _, writeErr := clientFile.Write(input); writeErr != nil && len(input) < 100_000 &&
		!errors.Is(writeErr, syscall.EPIPE) && !errors.Is(writeErr, syscall.ECONNRESET) {
		t.Fatal(writeErr)
	}
	syscall.Shutdown(fds[1], syscall.SHUT_WR)
	data, _ := io.ReadAll(clientFile)
	err = <-done
	return string(data), log.String(), err
}

func helperTestEnv(root string, wg store.WireGuard) helperEnv {
	paths := store.Paths{Root: root}
	return helperEnv{
		paths: paths, wg: wg, now: func() time.Time { return enrollTestNow },
		allowUID: func(uid uint32) bool { return uid == uint32(os.Getuid()) },
	}
}

func TestEnrollHelper(t *testing.T) {
	v := loadEnrollVectors(t)
	root := enrollRoot(t, v)
	wg := &testWG{up: true}
	env := helperTestEnv(root, wg)
	frame, err := cuvenenroll.EncodeHelperRequest(v.request(t))
	if err != nil {
		t.Fatal(err)
	}
	before := snapshotFiles(t, root)

	// Refusals leave every file as it was.
	replace := func(old, new string) []byte { return []byte(strings.Replace(string(frame), old, new, 1)) }
	lowOrder := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	otherKID := hex.EncodeToString([]byte("otherkid"))
	for _, test := range []struct {
		name  string
		input []byte
		want  cuvenenroll.ErrorCode
	}{
		{"malformed", []byte("{\"v\":1\n"), cuvenenroll.ErrBadRequest},
		{"no newline", bytes.TrimSuffix(frame, []byte("\n")), cuvenenroll.ErrBadRequest},
		{"oversize", append(bytes.Repeat([]byte(" "), 5000), frame...), cuvenenroll.ErrBadRequest},
		{"unknown key", replace(`"v":1,`, `"v":1,"x2":1,`), cuvenenroll.ErrBadRequest},
		{"duplicate key", replace(`"v":1,`, `"v":1,"v":1,`), cuvenenroll.ErrBadRequest},
		{"wrong type", replace(`"v":1,`, `"v":"1",`), cuvenenroll.ErrBadRequest},
		{"two lines", append(bytes.Clone(frame), frame...), cuvenenroll.ErrBadRequest},
		{"low-order key", replace(v["devicePublicKey"], lowOrder), cuvenenroll.ErrBadRequest},
		{"wrong proof", replace(`"m":"iPhone"`, `"m":"iPad"`), cuvenenroll.ErrBadProof},
		{"wrong kid", replace(v["kid"], otherKID), cuvenenroll.ErrClosed},
	} {
		answer, journal, err := helperExchange(t, env, test.input)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		resp, decodeErr := cuvenenroll.DecodeHelperResponse([]byte(answer))
		if decodeErr != nil || resp.OK || resp.Error != test.want {
			t.Fatalf("%s: answer %q, want %s", test.name, answer, test.want)
		}
		// A refusal is logged at warning, so it passes --peer-scrub's LogLevelMax=notice (R1).
		if !strings.Contains(journal, "refused: "+string(test.want)) || !strings.HasPrefix(journal, journalWarning) {
			t.Fatalf("%s: journal %q", test.name, journal)
		}
		sameSnapshot(t, root, before, test.name)
	}

	// A peer the uid check refuses gets no answer, and nothing is read.
	refusing := env
	refusing.allowUID = func(uint32) bool { return false }
	if answer, _, err := helperExchange(t, refusing, frame); err == nil || answer != "" {
		t.Fatalf("refused peer: %q %v", answer, err)
	}
	sameSnapshot(t, root, before, "refused peer")

	// The full path.
	answer, journal, err := helperExchange(t, env, frame)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cuvenenroll.DecodeHelperResponse([]byte(answer))
	if err != nil || !resp.OK || !resp.New {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if journal != "device family.1 joined code family (1 of 5)\n" {
		t.Fatalf("journal %q", journal)
	}
	r, err := cuvenenroll.Open(v.bytes(t, "sealKey"), v.request(t).KID, v.bytes(t, "ekmProof"), v.bytes(t, "devicePublicKey"), resp.Sealed)
	if err != nil || r.Name != "family.1" {
		t.Fatalf("open: %v %q", err, r.Name)
	}
	if !wg.peers[v["devicePublicKey"]] {
		t.Fatal("the interface lacks the new peer")
	}
	for _, secret := range []string{v["codeSecret"], base64.StdEncoding.EncodeToString(r.PresharedKey), v["proof"]} {
		if strings.Contains(journal, secret) {
			t.Fatal("the journal holds a secret")
		}
	}
	// Again: the same registration, not new.
	answer, journal, _ = helperExchange(t, env, frame)
	if resp, err := cuvenenroll.DecodeHelperResponse([]byte(answer)); err != nil || !resp.OK || resp.New {
		t.Fatalf("second answer %q", answer)
	}
	if journal != "device family.1 of code family registered again\n" {
		t.Fatalf("journal %q", journal)
	}

	// A held lock answers busy.
	unlock, err := store.Open(store.Paths{Root: root}, wg, nil).Lock(context.Background(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	answer, _, _ = helperExchange(t, env, frame)
	unlock()
	if resp, err := cuvenenroll.DecodeHelperResponse([]byte(answer)); err != nil || resp.Error != cuvenenroll.ErrBusy {
		t.Fatalf("locked: %q", answer)
	}
}

func TestEnrollHelperUID(t *testing.T) {
	v := loadEnrollVectors(t)
	root := enrollRoot(t, v)
	paths := store.Paths{Root: root}
	uid, ok := paths.RelayUID()
	if !ok || uid != os.Getuid()+1000 {
		t.Fatalf("relay uid %d %v", uid, ok)
	}
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o600)
	if _, ok := paths.RelayUID(); ok {
		t.Fatal("a missing user was found")
	}
}
