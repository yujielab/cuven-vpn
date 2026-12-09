package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll/store"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

type adminFixture struct {
	t    *testing.T
	v    enrollVectors
	root string
	wg   *testWG
	now  time.Time
}

func newAdminFixture(t *testing.T) *adminFixture {
	v := loadEnrollVectors(t)
	return &adminFixture{t: t, v: v, root: enrollRoot(t, v), wg: &testWG{up: true}, now: enrollTestNow}
}

// run runs one admin operation and returns its stdout and stderr.
func (f *adminFixture) run(args ...string) (string, string, error) {
	var stdout, stderr bytes.Buffer
	err := enrollAdmin(context.Background(), adminEnv{
		root: f.root, lockFD: -1, wg: f.wg, now: func() time.Time { return f.now },
	}, args, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func (f *adminFixture) ok(args ...string) (string, string) {
	f.t.Helper()
	stdout, stderr, err := f.run(args...)
	if err != nil {
		f.t.Fatalf("%v: %v (stderr %q)", args, err, stderr)
	}
	return stdout, stderr
}

func (f *adminFixture) fails(want string, args ...string) {
	f.t.Helper()
	before := snapshotFiles(f.t, f.root)
	_, _, err := f.run(args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		f.t.Fatalf("%v: %v, want an error with %q", args, err, want)
	}
	sameSnapshot(f.t, f.root, before, strings.Join(args, " "))
}

func (f *adminFixture) read(rel string) string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, rel))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

// enrollVectorDevice registers the vector's device with code family.
func (f *adminFixture) enrollVectorDevice() {
	f.t.Helper()
	s := store.Open(store.Paths{Root: f.root}, f.wg, func() time.Time { return f.now })
	if resp := s.Enroll(context.Background(), f.v.request(f.t)); !resp.OK {
		f.t.Fatalf("enroll: %+v", resp)
	}
}

var serverArgs = []string{"-host", "203.0.113.10", "-port", "443", "-pin", strings.Repeat("ab", 32)}

func TestEnrollAdminCodes(t *testing.T) {
	f := newAdminFixture(t)
	stdout, stderr := f.ok(append(append([]string{"code-add"}, serverArgs...), "-max", "3", "-expires", "1h", "office")...)
	payload, err := cuvenpayload.DecodeEnroll(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("payload %v", err)
	}
	if payload.Name != "office" || payload.Host != "203.0.113.10" || payload.Port != 443 || payload.CertificatePin != strings.Repeat("ab", 32) ||
		payload.ServerName != "" || payload.PeerPublicKey != f.v["serverPublicKey"] {
		t.Fatalf("payload %v", payload)
	}
	if !strings.HasPrefix(stderr, "Multi-device code office: up to 3 devices; new devices can join until 2026-12-01 19:40 UTC.\n") ||
		!strings.Contains(stderr, "cuvenctl code close office") {
		t.Fatalf("stderr %q", stderr)
	}
	if strings.Contains(stderr, payload.CodeSecret) {
		t.Fatal("stderr holds the code secret")
	}
	codes := f.read("etc/cuven/codes")
	if !strings.Contains(codes, "\noffice\topen\t3\t0\t2026-12-01T19:40:00Z\t2026-12-01T18:40:00Z\t"+payload.CodeSecret+"\n") {
		t.Fatalf("codes:\n%s", codes)
	}
	secret, _ := base64.StdEncoding.DecodeString(payload.CodeSecret)
	keys, _ := cuvenenroll.DeriveCode(secret)
	if !strings.HasSuffix(f.read("etc/cuven/enroll-keys"), base64.StdEncoding.EncodeToString(keys.RelayKey)+" # office\n") {
		t.Fatal("enroll-keys lacks the code's relay key")
	}
	// code-show prints the same payload again.
	shown, _ := f.ok(append(append([]string{"code-show"}, serverArgs...), "office")...)
	if shown != stdout {
		t.Fatal("code-show printed another payload")
	}
	never, _ := f.ok("code-add", "-host", "2001:db8::1", "-port", "8443", "-sni", "relay.example.com", "-expires", "never", "lab")
	if p, err := cuvenpayload.DecodeEnroll(strings.TrimSpace(never)); err != nil || p.ServerName != "relay.example.com" || p.CertificatePin != "" {
		t.Fatalf("sni payload: %v", err)
	}
	if !strings.Contains(f.read("etc/cuven/codes"), "\nlab\topen\t5\t0\t-\t") {
		t.Fatal("lab: default max or window")
	}

	// Errors.
	f.ok("code-add", "-host", "203.0.113.10", "-pin", strings.Repeat("ab", 32), "x")
	os.WriteFile(filepath.Join(f.root, "etc/cuven/clients"), []byte(f.read("etc/cuven/clients")+
		"iphone\t"+f.v["serverPublicKey"]+"\t10.66.66.9\t-\t2026-11-30T10:00:00Z\n"), 0o600)
	for _, test := range []struct {
		want string
		args []string
	}{
		{"the name family is already used by a code or a client", []string{"code-add", "family"}},
		{"the name iphone is already used by a code or a client", []string{"code-add", "iphone"}},
		{"1 to 24 characters", []string{"code-add", "fa.mily"}},
		{"1 to 24 characters", []string{"code-add", strings.Repeat("a", 25)}},
		{"--max must be from 1 to 253", []string{"code-add", "-max", "0", "y"}},
		{"--max must be from 1 to 253", []string{"code-add", "-max", "254", "y"}},
		{"--expires must be", []string{"code-add", "-expires", "8761h", "y"}},
		{"--expires must be", []string{"code-add", "-expires", "0d", "y"}},
		{"cannot create the payload", []string{"code-add", "-host", "example.com", "-pin", strings.Repeat("ab", 32), "y"}},
		{"there is no code named nope (see cuvenctl list)", []string{"code-show", "nope"}},
		{"there is no code named nope", []string{"code-close", "nope"}},
		{"takes one NAME", []string{"code-close"}},
		{"takes no arguments", []string{"list", "x"}},
		{"unknown -enroll-admin operation", []string{"frobnicate"}},
		{"invalid flags", []string{"code-close", "-frobnicate", "family"}},
	} {
		args := test.args
		if args[0] == "code-add" && !strings.Contains(strings.Join(args, " "), "-host") {
			args = append(append([]string{"code-add"}, serverArgs...), args[1:]...)
		}
		f.fails(test.want, args...)
	}
	// At most 64 codes.
	for i := len(strings.Split(strings.TrimSpace(f.read("etc/cuven/codes")), "\n")) - 1; i < cuvenenroll.MaxCodes; i++ {
		f.ok(append(append([]string{"code-add"}, serverArgs...), fmt.Sprintf("c%d", i))...)
	}
	f.fails("at most 64 codes", append(append([]string{"code-add"}, serverArgs...), "toomany")...)
}

func TestEnrollAdminOpenCloseRevoke(t *testing.T) {
	f := newAdminFixture(t)
	f.enrollVectorDevice()
	_, stderr := f.ok("code-close", "family")
	if !strings.Contains(stderr, "Code family is closed") || !strings.Contains(f.read("etc/cuven/codes"), "family\tclosed\t5\t1\t") {
		t.Fatalf("close: %q", stderr)
	}
	f.fails("--max must be from 1 (devices already added) to 253", "code-open", "-max", "0", "family")
	_, stderr = f.ok("code-open", "-max", "2", "-expires", "never", "family")
	if !strings.Contains(stderr, "Code family is open: 1 of 2 devices; new devices can join until the code is closed.") {
		t.Fatalf("open: %q", stderr)
	}
	f.ok("code-open", "family")
	if !strings.Contains(f.read("etc/cuven/codes"), "family\topen\t2\t1\t-\t") {
		t.Fatal("open without flags changed the limits")
	}

	stdout, _ := f.ok("counts")
	if stdout != "clients=1 devices=1 codes=1 open=1 relay-keys=1\n" {
		t.Fatalf("counts %q", stdout)
	}
	stdout, _ = f.ok("list")
	for _, want := range []string{
		`(?m)^CODE {22}STATE {4}DEVICES  NEW DEVICES UNTIL$`,
		`(?m)^family {20}open {5}1/2 {6}never$`,
		`(?m)^NAME {22}CODE {6}MODEL {3}IPV4 {11}IPV6 {11}ADDED {17}LATEST HANDSHAKE$`,
		`(?m)^family\.1 +family +iPhone +10\.66\.66\.2 +fd66:66::2 +2026-12-01T18:40:00Z +[0-9]+ days ago$`,
	} {
		if !regexp.MustCompile(want).MatchString(stdout) {
			t.Fatalf("list does not match %s:\n%s", want, stdout)
		}
	}
	f.wg.up = false
	stdout, stderr = f.ok("list")
	if !strings.Contains(stdout, " unknown\n") || !strings.Contains(stderr, "interface wg-cuven is not up") {
		t.Fatalf("list while down: %q %q", stdout, stderr)
	}
	f.wg.up = true
	stdout, _ = f.ok("code-list")
	if !strings.HasPrefix(stdout, "CODE ") || strings.Contains(stdout, "family.1") {
		t.Fatalf("code-list %q", stdout)
	}

	// device-revoke: the peer, client row and relay key go, a tombstone stays.
	f.fails("there is no device named nope", "device-revoke", "nope")
	f.ok("device-revoke", "-close-code", "family.1")
	if strings.Contains(f.read("etc/wireguard/wg-cuven.conf"), f.v["devicePublicKey"]) ||
		strings.Contains(f.read("etc/cuven/clients"), "family.1") || strings.Contains(f.read("etc/cuven/relay-keys"), "family.1") ||
		f.wg.peers[f.v["devicePublicKey"]] {
		t.Fatal("device-revoke left the device")
	}
	if !strings.Contains(f.read("etc/cuven/revoked"), f.v["devicePublicKey"]+"\tfamily\tfamily.1\t2026-12-01T18:40:00Z\n") ||
		!strings.Contains(f.read("etc/cuven/codes"), "family\tclosed\t2\t1\t") {
		t.Fatal("no tombstone, or the code is not closed")
	}
	stdout, _ = f.ok("list")
	if !regexp.MustCompile(`(?m)^family +closed +1/2 +never   \(1 revoked\)$`).MatchString(stdout) {
		t.Fatalf("list after revoke:\n%s", stdout)
	}
	s := store.Open(store.Paths{Root: f.root}, f.wg, func() time.Time { return f.now })
	f.ok("code-open", "family")
	if resp := s.Enroll(context.Background(), f.v.request(t)); resp.Error != cuvenenroll.ErrDeviceRevoked {
		t.Fatalf("re-enroll after revoke: %+v", resp)
	}

	// code-revoke without -devices keeps the devices, marked with "*".
	f.ok("code-open", "-max", "5", "family")
	other := newEnrollDevice(t, f)
	f.ok("code-revoke", "family")
	stdout, _ = f.ok("list")
	if !strings.Contains(stdout, other+" ") || !strings.Contains(stdout, " family* ") || !strings.Contains(stdout, "* code revoked") ||
		strings.Contains(f.read("etc/cuven/enroll-keys"), "# family") || strings.Contains(f.read("etc/cuven/revoked"), "family") {
		t.Fatalf("code-revoke:\n%s", stdout)
	}
	f.fails("the name family is already used by a code or a client", append(append([]string{"code-add"}, serverArgs...), "family")...)
	// Revoking a device of a revoked code writes no tombstone.
	f.ok("device-revoke", other)
	if strings.Contains(f.read("etc/cuven/revoked"), other) {
		t.Fatal("a tombstone for a revoked code")
	}
}

// newEnrollDevice registers a fresh device with code family and returns its name.
func newEnrollDevice(t *testing.T, f *adminFixture) string {
	t.Helper()
	private := bytes.Repeat([]byte{0x77}, 32)
	public, _ := curve25519PublicKey(private)
	secret := f.v.bytes(t, "codeSecret")
	keys, _ := cuvenenroll.DeriveCode(secret)
	dh, err := cuvenenroll.DH(private, f.v.bytes(t, "serverPublicKey"))
	if err != nil {
		t.Fatal(err)
	}
	proofKey, _, _ := cuvenenroll.SessionKeys(dh, keys.EnrollKey)
	x := bytes.Repeat([]byte{0x11}, 32)
	s := store.Open(store.Paths{Root: f.root}, f.wg, func() time.Time { return f.now })
	resp, info := s.EnrollWithInfo(context.Background(), cuvenenroll.HelperRequest{
		KID: keys.KID, X: x, DK: public, Proof: cuvenenroll.Proof(proofKey, keys.KID, x, public, ""),
	})
	if !resp.OK {
		t.Fatalf("enroll: %+v", resp)
	}
	return info.Device
}

func TestEnrollAdminCodeRevokeDevices(t *testing.T) {
	f := newAdminFixture(t)
	f.enrollVectorDevice()
	second := newEnrollDevice(t, f)
	f.ok("code-revoke", "-devices", "family")
	for _, name := range []string{"family.1", second} {
		if strings.Contains(f.read("etc/cuven/clients"), name) || strings.Contains(f.read("etc/cuven/relay-keys"), name) ||
			strings.Contains(f.read("etc/wireguard/wg-cuven.conf"), name) {
			t.Fatalf("%s is left", name)
		}
	}
	if len(f.wg.peers) != 0 || strings.Contains(f.read("etc/cuven/codes"), "family") {
		t.Fatal("peers or the code are left")
	}
	stdout, _ := f.ok("counts")
	if stdout != "clients=0 devices=0 codes=0 open=0 relay-keys=0\n" {
		t.Fatalf("counts %q", stdout)
	}
}

func TestEnrollAdminRecoverAndLock(t *testing.T) {
	f := newAdminFixture(t)
	before := snapshotFiles(t, f.root)
	// A leftover manifest is rolled back by the next operation.
	os.Mkdir(filepath.Join(f.root, "etc/cuven/.txn"), 0o700)
	os.WriteFile(filepath.Join(f.root, "etc/cuven/.txn/codes"), []byte(f.read("etc/cuven/codes")), 0o600)
	os.WriteFile(filepath.Join(f.root, "etc/cuven/.txn/manifest"),
		[]byte("# Cuven Solomon transaction manifest v1\n1\t0600\t0\t0\tetc/cuven/codes\tetc/cuven/.txn/codes\n"), 0o600)
	os.WriteFile(filepath.Join(f.root, "etc/cuven/codes"), []byte("half written"), 0o600)
	_, stderr := f.ok("recover")
	if stderr != "recovered an interrupted change\n" {
		t.Fatalf("stderr %q", stderr)
	}
	sameSnapshot(t, f.root, before, "recover")
	if _, stderr = f.ok("recover"); stderr != "" {
		t.Fatalf("second recover: %q", stderr)
	}

	// -lock-fd must be /etc/cuven/lock.
	lock, err := os.Open(filepath.Join(f.root, "etc/cuven/lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	other, err := os.Open(filepath.Join(f.root, "etc/cuven/codes"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	env := adminEnv{root: f.root, wg: f.wg, now: func() time.Time { return f.now }}
	var out bytes.Buffer
	env.lockFD = int(other.Fd())
	if err := enrollAdmin(context.Background(), env, []string{"counts"}, &out, &out); err == nil || !strings.Contains(err.Error(), "is not") {
		t.Fatalf("a different file was accepted as the lock: %v", err)
	}
	env.lockFD = int(lock.Fd())
	if err := enrollAdmin(context.Background(), env, []string{"counts"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	env.lockFD = 987
	if err := enrollAdmin(context.Background(), env, []string{"counts"}, &out, &out); err == nil {
		t.Fatal("a closed descriptor was accepted")
	}

	// recover without an installation does nothing.
	empty := adminEnv{root: t.TempDir(), lockFD: -1, wg: f.wg}
	if err := enrollAdmin(context.Background(), empty, []string{"recover"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if err := enrollAdmin(context.Background(), empty, nil, &out, &out); err == nil {
		t.Fatal("no operation was accepted")
	}
}

func curve25519PublicKey(private []byte) ([]byte, error) {
	return curve25519.X25519(private, curve25519.Basepoint)
}

// TestEnrollAdminAltHost checks that -alt-host embeds the "ha" alternates in a code and that invalid alternates
// are rejected (multi-pinned-IP, R18 ip-block).
func TestEnrollAdminAltHost(t *testing.T) {
	f := newAdminFixture(t)
	stdout, _ := f.ok(append(append([]string{"code-add"}, serverArgs...),
		"-alt-host", "198.51.100.7", "-alt-host", "198.51.100.8", "office")...)
	payload, err := cuvenpayload.DecodeEnroll(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("payload %v", err)
	}
	if len(payload.HostAlternates) != 2 || payload.HostAlternates[0] != "198.51.100.7" || payload.HostAlternates[1] != "198.51.100.8" {
		t.Fatalf("HostAlternates = %v, want the two alternates", payload.HostAlternates)
	}
	// A third alternate, and a non-numeric one, are rejected (reported against "ha").
	f.fails("ha", append(append([]string{"code-add"}, serverArgs...),
		"-alt-host", "198.51.100.7", "-alt-host", "198.51.100.8", "-alt-host", "198.51.100.9", "three")...)
	f.fails("ha", append(append([]string{"code-add"}, serverArgs...), "-alt-host", "relay.example.com", "name")...)
}
