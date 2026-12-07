package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
)

func runRomeNewUser(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	opts, err := parseFlags(args, &output)
	if err != nil {
		return "", err
	}
	if opts.mode != modeRomeNewUser {
		t.Fatalf("mode %q", opts.mode)
	}
	var link bytes.Buffer
	err = newRomeUser(opts.payload, opts.romeUser, &link)
	return link.String(), err
}

// -rome-new-user prints a link whose key pair matches the users-file line it writes, and the line loads as a user.
func TestRomeNewUser(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "user")
	text, err := runRomeNewUser(t, "-rome-new-user", "-rome-user-out", out, "-payload-name", "家里的手机",
		"-payload-host", "203.0.113.10,2001:db8::10", "-payload-port", "8443", "-payload-pin", testPin, "-rome-carriers", "1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, rome.LinkPrefix) || strings.Count(text, "\n") != 1 || !strings.HasSuffix(text, "\n") {
		t.Fatalf("output %q", text)
	}
	link, err := rome.ParseLink(strings.TrimSuffix(text, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	wantHosts := []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::10")}
	if link.Name != "家里的手机" || !slices.Equal(link.Hosts, wantHosts) || link.Port != 8443 || link.SNI != "" ||
		hex.EncodeToString(link.Pin) != testPin || link.Carriers != rome.CarrierQUIC || link.ServerKey != nil {
		t.Fatalf("link %v carriers %d", link, link.Carriers)
	}
	line, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	public := link.PrivateKey().Public().(ed25519.PublicKey)
	want := base64.RawURLEncoding.EncodeToString(link.KeyID[:]) + " " + base64.RawURLEncoding.EncodeToString(public) + "\n"
	if string(line) != want {
		t.Fatalf("line %q, want %q", line, want)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info.Mode(), err)
	}
	if strings.Contains(string(line), base64.RawURLEncoding.EncodeToString(link.Seed[:])) {
		t.Fatal("the line holds the private key")
	}
	server, err := cuventransport.NewRomeServer(cuventransport.RomeOptions{UsersFile: out})
	if err != nil || server.Users() != 1 {
		t.Fatalf("users file: %v", err)
	}

	// The output file must be new: nothing is printed and the file is kept.
	text, err = runRomeNewUser(t, "-rome-new-user", "-rome-user-out", out, "-payload-name", "again",
		"-payload-host", "203.0.113.10", "-payload-sni", "relay.example.com")
	if err == nil || text != "" {
		t.Fatalf("existing output file: %q, %v", text, err)
	}
	if again, _ := os.ReadFile(out); !bytes.Equal(again, line) {
		t.Fatal("the existing file changed")
	}

	// A server name instead of a pin; both carriers by default; every user gets new keys.
	second := filepath.Join(dir, "second")
	text, err = runRomeNewUser(t, "-rome-new-user", "-rome-user-out", second, "-payload-name", "laptop",
		"-payload-host", "203.0.113.10", "-payload-sni", "relay.example.com")
	if err != nil {
		t.Fatal(err)
	}
	other, err := rome.ParseLink(strings.TrimSpace(text))
	if err != nil || other.SNI != "relay.example.com" || other.Pin != nil || other.Port != 443 || other.Carriers != 0 {
		t.Fatalf("link %v carriers %d: %v", other, other.Carriers, err)
	}
	if other.KeyID == link.KeyID || other.Seed == link.Seed {
		t.Fatal("two users share keys")
	}
}

func TestRomeNewUserRejectsInvalidFlags(t *testing.T) {
	out := func() string { return filepath.Join(t.TempDir(), "user") }
	base := func(extra ...string) []string {
		return append([]string{"-rome-new-user", "-rome-user-out", out(), "-payload-name", "phone",
			"-payload-host", "203.0.113.10", "-payload-pin", testPin}, extra...)
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"no name":         {[]string{"-rome-new-user", "-rome-user-out", out(), "-payload-host", "203.0.113.10", "-payload-pin", testPin}, "requires -payload-name"},
		"no host":         {[]string{"-rome-new-user", "-rome-user-out", out(), "-payload-name", "a", "-payload-pin", testPin}, "requires -payload-host"},
		"no sni or pin":   {[]string{"-rome-new-user", "-rome-user-out", out(), "-payload-name", "a", "-payload-host", "203.0.113.10"}, "requires -payload-sni or -payload-pin"},
		"no output":       {[]string{"-rome-new-user", "-payload-name", "a", "-payload-host", "203.0.113.10", "-payload-pin", testPin}, "requires -rome-user-out"},
		"host name":       {base("-payload-host", "relay.example.com"), "-payload-host must be"},
		"zone":            {base("-payload-host", "fe80::1%eth0"), "-payload-host must be"},
		"mapped":          {base("-payload-host", "::ffff:203.0.113.10"), "-payload-host must be"},
		"empty host item": {base("-payload-host", "203.0.113.10,"), "-payload-host must be"},
		"nine hosts":      {base("-payload-host", strings.Repeat("203.0.113.10,", 8)+"203.0.113.11"), "at most 8"},
		"port":            {base("-payload-port", "0"), "-payload-port must be"},
		"pin":             {base("-payload-pin", strings.ToUpper(testPin)), "-payload-pin must be"},
		"short pin":       {base("-payload-pin", testPin[:62]), "-payload-pin must be"},
		"sni":             {base("-payload-sni", "Relay.Example.com"), "sni"},
		"carriers":        {base("-rome-carriers", "4"), "-rome-carriers must be"},
		"no carriers":     {base("-rome-carriers", "0"), "-rome-carriers must be"},
		"long name":       {base("-payload-name", strings.Repeat("a", 65)), "-payload-name must be"},
		"control":         {base("-payload-name", "a\nb"), "-payload-name must be"},
		"invalid UTF-8":   {base("-payload-name", "a\xffb"), "-payload-name must be"},
	} {
		text, err := runRomeNewUser(t, test.args...)
		if err == nil || !strings.Contains(err.Error(), test.want) || text != "" {
			t.Fatalf("%s: %q, %v; want %q", name, text, err, test.want)
		}
	}
}

func TestRomeNewUserFlags(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"payload flag of the WireGuard payload": {[]string{"-rome-new-user", "-payload-address", "10.66.66.2/32"}, "-payload-address requires -client-payload"},
		"output while serving":                  {[]string{"-rome-user-out", "x"}, "-rome-user-out requires -rome-new-user"},
		"carriers with the payload":             {[]string{"-client-payload", "-rome-carriers", "1"}, "-rome-carriers requires -rome-new-user"},
		"two modes":                             {[]string{"-client-payload", "-rome-new-user"}, "-client-payload and -rome-new-user cannot be combined"},
		"server flag":                           {[]string{"-rome-new-user", "-rome-users", "u"}, "-rome-users cannot be used with -rome-new-user"},
		"payload flag while serving":            {[]string{"-payload-name", "a"}, "-payload-name requires -client-payload or -rome-new-user"},
	} {
		var output bytes.Buffer
		if _, err := parseFlags(test.args, &output); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: error %v does not mention %q", name, err, test.want)
		}
	}
}

// romeUserLine returns a users-file line for a new random user.
func romeUserLine(t *testing.T, options string) string {
	t.Helper()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(base64.RawURLEncoding.EncodeToString(id[:])+" "+base64.RawURLEncoding.EncodeToString(public)+" "+options) + "\n"
}

// With Rome the reload status also holds the users file's digest and the number of users; a users file that does not
// load keeps the previous keys and users, and the relay may serve Rome alone.
func TestReloadStatusRome(t *testing.T) {
	f := &reloadFixture{dir: t.TempDir(), logs: &bytes.Buffer{}}
	f.keyFile = filepath.Join(f.dir, "relay-keys")
	usersFile := filepath.Join(f.dir, "rome-users")
	users1 := romeUserLine(t, "")
	f.write(t, f.keyFile, keyLines(1))
	f.write(t, usersFile, users1)
	sources := keySources{keyFile: f.keyFile, https: true, rome: true}
	set, err := loadRelayKeys(sources)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := cuventransport.NewKeyRing(set.relay)
	if err != nil {
		t.Fatal(err)
	}
	f.reloader = newKeyReloader(sources, ring, reloadStatusPath(f.dir))
	if f.reloader.rome, err = cuventransport.NewRomeServer(cuventransport.RomeOptions{UsersFile: usersFile}); err != nil {
		t.Fatal(err)
	}
	var logsMu sync.Mutex
	f.reloader.logf = func(format string, args ...any) {
		logsMu.Lock()
		defer logsMu.Unlock()
		fmt.Fprintf(f.logs, format+"\n", args...)
	}
	f.reloader.started(set)
	want := fmt.Sprintf("v=1 gen=0 result=ok relay-keys=%s enroll-keys=- rome-users=%s keys=1 codes=0 users=1\n",
		sha256Hex(keyLines(1)), sha256Hex(users1))
	if got := f.status(t); got != want {
		t.Fatalf("startup status %q, want %q", got, want)
	}

	// No relay key is left: Rome alone is served.
	users2 := users1 + "# a comment\n" + romeUserLine(t, "sessions=2 rate=1000000")
	f.write(t, f.keyFile, "")
	f.write(t, usersFile, users2)
	if err := f.reloader.reload(); err != nil {
		t.Fatal(err)
	}
	want = fmt.Sprintf("v=1 gen=1 result=ok relay-keys=%s enroll-keys=- rome-users=%s keys=0 codes=0 users=2\n",
		sha256Hex(""), sha256Hex(users2))
	if got := f.status(t); got != want || f.reloader.rome.Users() != 2 || ring.Len() != 0 {
		t.Fatalf("status %q, want %q", got, want)
	}
	logsMu.Lock()
	logged := f.logs.String()
	logsMu.Unlock()
	if !strings.Contains(logged, "reloaded 0 relay key(s), 0 enrollment code(s) and 2 Rome user(s)") {
		t.Fatalf("log %q", logged)
	}

	// A users file that does not parse keeps everything, even relay keys that loaded.
	bad := users2 + "not a user\n"
	f.write(t, f.keyFile, keyLines(1, 2))
	f.write(t, usersFile, bad)
	if err := f.reloader.reload(); err == nil {
		t.Fatal("a bad users file was accepted")
	}
	want = fmt.Sprintf("v=1 gen=1 result=failed relay-keys=%s enroll-keys=- rome-users=%s stage=parse\n",
		sha256Hex(keyLines(1, 2)), sha256Hex(bad))
	if got := f.status(t); got != want || f.reloader.rome.Users() != 2 || ring.Len() != 0 {
		t.Fatalf("status %q, want %q", got, want)
	}

	// Whoever may write the users file could add users: a group-writable file is refused unread.
	f.write(t, usersFile, users1)
	if err := os.Chmod(usersFile, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := f.reloader.reload(); err == nil || !strings.HasSuffix(f.status(t), " rome-users=- stage=read\n") {
		t.Fatalf("group-writable users file: %v, status %q", err, f.status(t))
	}
	if err := os.Chmod(usersFile, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := f.reloader.reload(); err != nil || f.reloader.rome.Users() != 1 || ring.Len() != 2 {
		t.Fatalf("after the fix: %v", err)
	}

	// Without Rome a relay with no key at all is still refused.
	if _, err := loadRelayKeys(keySources{keyFile: f.keyFile, https: true}); err != nil {
		t.Fatal(err)
	}
	f.write(t, f.keyFile, "")
	if _, err := loadRelayKeys(keySources{keyFile: f.keyFile, https: true}); stageOf(err) != stageEmpty {
		t.Fatalf("no keys without Rome: %v", err)
	}
}
