package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testKey(value byte) []byte { return bytes.Repeat([]byte{value}, 32) }

func encodedKey(value byte) string { return base64.StdEncoding.EncodeToString(testKey(value)) }

func writeKeyFile(t *testing.T, mode os.FileMode, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "relay.keys")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// readKeys reads a key file of at most 32 keys.
func readKeys(path string, rule permissionRule) ([][]byte, error) {
	keys, _, err := readKeyFile(path, rule, maxRelayKeys)
	return keys, err
}

// setFileOwner makes readKeyFile see every file as owned by uid.
func setFileOwner(t *testing.T, uid uint32) {
	t.Helper()
	old := fileOwner
	fileOwner = func(fs.FileInfo) (uint32, bool) { return uid, true }
	t.Cleanup(func() { fileOwner = old })
}

// The key file rule (C A13): group read only for a file owned by root, so
// root:cuven-relay 0640 and cuven-relay 0600 pass.
func TestKeyFilePermissionCheck(t *testing.T) {
	content := encodedKey(1) + "\n"
	setFileOwner(t, 1000)
	for _, mode := range []os.FileMode{0o640, 0o440, 0o604, 0o644, 0o660, 0o666, 0o620, 0o602} {
		_, err := readKeys(writeKeyFile(t, mode, content), keyFileRule)
		if err == nil || !strings.Contains(err.Error(), "group or others") {
			t.Fatalf("mode %04o: accepted a key file others can access: %v", mode, err)
		}
		if strings.Contains(err.Error(), encodedKey(1)) {
			t.Fatal("error message contains key material")
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		keys, err := readKeys(writeKeyFile(t, mode, content), keyFileRule)
		if err != nil || len(keys) != 1 || !bytes.Equal(keys[0], testKey(1)) {
			t.Fatalf("mode %04o: %v", mode, err)
		}
	}
	setFileOwner(t, 0)
	for _, mode := range []os.FileMode{0o640, 0o440, 0o600} {
		if _, err := readKeys(writeKeyFile(t, mode, content), keyFileRule); err != nil {
			t.Fatalf("root-owned mode %04o refused: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o644, 0o660, 0o650, 0o641} {
		if _, err := readKeys(writeKeyFile(t, mode, content), keyFileRule); err == nil {
			t.Fatalf("root-owned mode %04o accepted", mode)
		}
	}
	// Credentials may be group-readable through a systemd ACL, never world-readable.
	if _, err := readKeys(writeKeyFile(t, 0o440, content), credentialRule); err != nil {
		t.Fatalf("group-readable credential refused: %v", err)
	}
	if _, err := readKeys(writeKeyFile(t, 0o444, content), credentialRule); err == nil {
		t.Fatal("world-readable credential accepted")
	}
	if _, err := readKeys(t.TempDir(), keyFileRule); err == nil {
		t.Fatal("directory accepted as key file")
	}
}

func TestKeyFileFormat(t *testing.T) {
	raw := strings.TrimRight(encodedKey(3), "=")
	content := "# relay keys\n\n" + encodedKey(1) + "\r\n  " + encodedKey(2) + "  # laptop\n" + raw + "\n#" + encodedKey(4) + "\n"
	keys, err := readKeys(writeKeyFile(t, 0o600, content), keyFileRule)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || !bytes.Equal(keys[0], testKey(1)) || !bytes.Equal(keys[1], testKey(2)) || !bytes.Equal(keys[2], testKey(3)) {
		t.Fatalf("parsed %d keys", len(keys))
	}
	var many strings.Builder
	for i := range 33 {
		many.WriteString(encodedKey(byte(i+1)) + "\n")
	}
	secret := base64.StdEncoding.EncodeToString(testKey(9)[:31])
	for name, content := range map[string]string{
		"too many": many.String(),
		"invalid":  encodedKey(1) + "\nnot-base64!\n",
		"short":    secret + "\n",
		"zero":     base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n",
		"url safe": strings.NewReplacer("+", "-", "/", "_").Replace(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))) + "\n",
	} {
		_, err := readKeys(writeKeyFile(t, 0o600, content), keyFileRule)
		if err == nil {
			t.Fatalf("%s: accepted invalid key file", name)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: error message contains key material", name)
		}
	}
	if _, err := readKeys(writeKeyFile(t, 0o600, encodedKey(1)+"\n"+encodedKey(1)+"\n"), keyFileRule); err != nil {
		t.Fatal(err)
	}
	// A file without keys is valid (C A12): the enrollment keys of a
	// server without codes, or a relay that serves only codes.
	for _, content := range []string{"", "# nothing\n\n"} {
		if keys, err := readKeys(writeKeyFile(t, 0o600, content), keyFileRule); err != nil || len(keys) != 0 {
			t.Fatalf("empty key file: %d keys, %v", len(keys), err)
		}
	}
	// An HTTPS relay's key file holds up to 256 keys.
	var full strings.Builder
	for i := range 256 {
		full.WriteString(base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{1}, 30), byte(i), byte(i>>8))) + "\n")
	}
	if keys, _, err := readKeyFile(writeKeyFile(t, 0o600, full.String()), keyFileRule, 256); err != nil || len(keys) != 256 {
		t.Fatalf("256 keys: %d, %v", len(keys), err)
	}
}

func TestLoadRelayKeysMergesSources(t *testing.T) {
	keyFile := writeKeyFile(t, 0o600, encodedKey(2)+"\n"+encodedKey(1)+"\n")
	credentials := t.TempDir()
	if err := os.WriteFile(filepath.Join(credentials, credentialName), []byte(encodedKey(3)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	load := func(keyFile, environment, credentialsDir string) ([][]byte, error) {
		set, err := loadRelayKeys(keySources{keyFile: keyFile, environment: environment, credentialsDir: credentialsDir})
		return set.relay, err
	}
	keys, err := load(keyFile, encodedKey(1), credentials)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || !bytes.Equal(keys[0], testKey(1)) || !bytes.Equal(keys[1], testKey(2)) || !bytes.Equal(keys[2], testKey(3)) {
		t.Fatalf("merged %d keys", len(keys))
	}
	// A missing credential file is not an error.
	if keys, err := load("", encodedKey(1), t.TempDir()); err != nil || len(keys) != 1 {
		t.Fatalf("missing credential: %d keys, %v", len(keys), err)
	}
	if _, err := load("", "", t.TempDir()); err == nil {
		t.Fatal("started without a key")
	}
	if _, err := load("", "invalid", ""); err == nil || strings.Contains(err.Error(), "invalid") {
		t.Fatalf("invalid environment key: %v", err)
	}
	if err := os.Chmod(filepath.Join(credentials, credentialName), 0o404); err != nil {
		t.Fatal(err)
	}
	if _, err := load("", "", credentials); err == nil {
		t.Fatal("accepted a world-readable credential")
	}
}

// The enrollment keys (§7.2): zero relay keys with a code over HTTPS, never
// zero of both, never a key in both files, and the key limits per mode.
func TestLoadEnrollmentKeys(t *testing.T) {
	empty := writeKeyFile(t, 0o600, "# none\n")
	codes := writeKeyFile(t, 0o600, encodedKey(7)+" # family\n")
	relay := writeKeyFile(t, 0o600, encodedKey(1)+"\n")
	set, err := loadRelayKeys(keySources{keyFile: empty, enrollKeyFile: codes, https: true})
	if err != nil || len(set.relay) != 0 || len(set.enroll) != 1 || !bytes.Equal(set.enroll[0], testKey(7)) {
		t.Fatalf("zero relay keys and one code: %+v, %v", set, err)
	}
	if set.relayDigest != sha256Hex("# none\n") || set.enrollDigest != sha256Hex(encodedKey(7)+" # family\n") {
		t.Fatal("digests are not the files' SHA-256")
	}
	for name, test := range map[string]struct {
		src   keySources
		want  string
		stage string
	}{
		"nothing": {keySources{keyFile: empty, enrollKeyFile: empty, https: true}, "no relay key and no enrollment code", stageEmpty},
		"both": {keySources{keyFile: writeKeyFile(t, 0o600, encodedKey(7)+"\n"), enrollKeyFile: codes, https: true},
			"a key is both a relay key and an enrollment key", stageDuplicate},
		"environment in both": {keySources{environment: encodedKey(7), enrollKeyFile: codes, https: true},
			"a key is both", stageDuplicate},
		"codes without HTTPS": {keySources{keyFile: empty, enrollKeyFile: codes}, "requires -https3", stageEmpty},
		"bad code":            {keySources{keyFile: relay, enrollKeyFile: writeKeyFile(t, 0o600, "x\n"), https: true}, "line 1", stageParse},
		"open code file":      {keySources{keyFile: relay, enrollKeyFile: writeKeyFile(t, 0o604, ""), https: true}, "group or others", stageRead},
		"missing code file":   {keySources{keyFile: relay, enrollKeyFile: filepath.Join(t.TempDir(), "none"), https: true}, "-enroll-key-file", stageRead},
	} {
		_, err := loadRelayKeys(test.src)
		if err == nil || !strings.Contains(err.Error(), test.want) || stageOf(err) != test.stage {
			t.Errorf("%s: error %v (stage %s), want %q at %s", name, err, stageOf(err), test.want, test.stage)
		}
	}
	var many strings.Builder
	for i := range 65 {
		many.WriteString(base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{2}, 31), byte(i))) + "\n")
	}
	if _, err := loadRelayKeys(keySources{keyFile: relay, enrollKeyFile: writeKeyFile(t, 0o600, many.String()), https: true}); err == nil ||
		stageOf(err) != stageLimit {
		t.Fatalf("65 codes: %v", err)
	}
	var keys strings.Builder
	for i := range 256 {
		keys.WriteString(base64.StdEncoding.EncodeToString(append(bytes.Repeat([]byte{3}, 30), byte(i), byte(i>>8))) + "\n")
	}
	manyRelayKeys := writeKeyFile(t, 0o600, keys.String())
	if set, err := loadRelayKeys(keySources{keyFile: manyRelayKeys, https: true}); err != nil || len(set.relay) != 256 {
		t.Fatalf("256 HTTPS relay keys: %v", err)
	}
	if _, err := loadRelayKeys(keySources{keyFile: manyRelayKeys}); err == nil || stageOf(err) != stageLimit {
		t.Fatalf("256 raw UDP relay keys: %v", err)
	}
}

func sha256Hex(s string) string {
	digest := sha256.Sum256([]byte(s))
	return hex.EncodeToString(digest[:])
}

func TestGenerateKey(t *testing.T) {
	opts, err := parseFlags([]string{"-generate-key"}, io.Discard)
	if err != nil || !opts.generateKey {
		t.Fatalf("-generate-key not parsed: %v", err)
	}
	var first, second bytes.Buffer
	if err := writeNewKey(&first); err != nil {
		t.Fatal(err)
	}
	if err := writeNewKey(&second); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(first.String(), "\n")
	if strings.Contains(line, "\n") || line == strings.TrimSuffix(second.String(), "\n") {
		t.Fatal("generated keys are not single fresh lines")
	}
	key, err := decodeRelayKey([]byte(line))
	if err != nil || len(key) != 32 {
		t.Fatalf("generated key does not decode: %v", err)
	}
	// The generated key works as a key file line.
	if keys, err := readKeys(writeKeyFile(t, 0o600, first.String()), keyFileRule); err != nil || !bytes.Equal(keys[0], key) {
		t.Fatalf("generated key rejected by the key file reader: %v", err)
	}
}

func TestFlagDefaultsAndValidation(t *testing.T) {
	opts, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.version != 3 || !opts.tcpDecoy || opts.tcpDecoySet || opts.maxPeersPerIP != 16 || opts.maxPeers != 0 ||
		opts.maxSessionsPerKey != 0 || opts.enrollSocket != "/run/cuven-enroll.sock" {
		t.Fatalf("unexpected defaults %+v", opts)
	}
	if _, err := parseFlags([]string{"extra"}, io.Discard); err == nil {
		t.Fatal("accepted a positional argument")
	}
	t.Setenv(keyEnvironment, encodedKey(1))
	t.Setenv(credentialsDirs, "")
	for name, args := range map[string][]string{
		"version 4":            {"-envelope-version", "4"},
		"version 0":            {"-envelope-version", "0"},
		"legacy over HTTPS/3":  {"-https3", "-envelope-version", "2", "-tls-cert", "c", "-tls-key", "k"},
		"decoy without h3":     {"-decoy-url", "https://example.test"},
		"dir without h3":       {"-decoy-dir", "/tmp"},
		"tcp decoy without h3": {"-tcp-decoy"},
		"both decoys":          {"-https3", "-decoy-url", "https://example.test", "-decoy-dir", "/tmp"},
		"cert without h3":      {"-tls-cert", "c"},
		"h3 without cert":      {"-https3"},
		"h3 with key only":     {"-https3", "-tls-key", "k"},
		"public upstream":      {"-upstream", "192.0.2.1:51820", "-listen", "127.0.0.1:0"},
	} {
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := run(t.Context(), opts); err == nil {
			t.Fatalf("%s: accepted invalid flags", name)
		}
	}
}

func TestFlagModes(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		mode string
	}{
		"serve":         {nil, modeServe},
		"generate key":  {[]string{"-generate-key"}, modeGenerateKey},
		"mode flag off": {[]string{"-generate-key=false", "-listen", "127.0.0.1:0"}, modeServe},
		"generate cert": {[]string{
			"-generate-cert", "-tls-cert", "c", "-tls-key", "k", "-cert-ip", "203.0.113.10", "-cert-dns", "relay.example.com", "-force",
		}, modeGenerateCert},
		"print pin": {[]string{"-print-pin", "-tls-cert", "c"}, modePrintPin},
		"client payload": {[]string{
			"-client-payload", "-payload-host", "203.0.113.10", "-payload-port", "443", "-payload-sni", "relay.example.com",
			"-payload-pin", "00", "-payload-name", "n", "-payload-address", "10.66.66.2/32", "-payload-server-public-key", "k",
			"-payload-private-key-file", "f", "-payload-preshared-key-file", "f", "-payload-relay-key-file", "f",
		}, modeClientPayload},
		"enroll helper":     {[]string{"-enroll-helper"}, modeEnrollHelper},
		"enroll admin":      {[]string{"-enroll-admin", "recover"}, modeEnrollAdmin},
		"enroll admin root": {[]string{"-enroll-admin", "-root", "/tmp/r", "-lock-fd", "9", "counts"}, modeEnrollAdmin},
	} {
		opts, err := parseFlags(test.args, io.Discard)
		if err != nil || opts.mode != test.mode {
			t.Fatalf("%s: mode %q, %v", name, opts.mode, err)
		}
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"two modes":                      {[]string{"-generate-key", "-generate-cert"}, "-generate-key and -generate-cert cannot be combined"},
		"payload and pin":                {[]string{"-print-pin", "-client-payload"}, "cannot be combined"},
		"server flag with a mode":        {[]string{"-generate-key", "-key-file", "k"}, "-key-file cannot be used with -generate-key"},
		"listen with generate cert":      {[]string{"-generate-cert", "-listen", ":443"}, "-listen cannot be used with -generate-cert"},
		"key with print pin":             {[]string{"-print-pin", "-tls-cert", "c", "-tls-key", "k"}, "-tls-key cannot be used with -print-pin"},
		"certificate with payload":       {[]string{"-client-payload", "-tls-cert", "c"}, "-tls-cert cannot be used with -client-payload"},
		"ACME with print pin":            {[]string{"-print-pin", "-acme-domain", "relay.example.com"}, "-acme-domain cannot be used with -print-pin"},
		"certificate name while serving": {[]string{"-cert-ip", "203.0.113.10"}, "-cert-ip requires -generate-cert"},
		"force while serving":            {[]string{"-force"}, "-force requires -generate-cert"},
		"certificate name with payload":  {[]string{"-client-payload", "-cert-dns", "relay.example.com"}, "-cert-dns requires -generate-cert"},
		"payload flag while serving":     {[]string{"-payload-host", "203.0.113.10"}, "-payload-host requires -client-payload"},
		"payload flag with a mode":       {[]string{"-generate-cert", "-payload-pin", "00"}, "-payload-pin requires -client-payload"},
		"positional argument":            {[]string{"-generate-key", "extra"}, "unexpected argument"},
		"helper and admin":               {[]string{"-enroll-helper", "-enroll-admin"}, "-enroll-helper and -enroll-admin cannot be combined"},
		"server flag with the helper":    {[]string{"-enroll-helper", "-listen", ":443"}, "-listen cannot be used with -enroll-helper"},
		"root with the helper":           {[]string{"-enroll-helper", "-root", "/tmp/r"}, "-root requires -enroll-admin"},
		"argument with the helper":       {[]string{"-enroll-helper", "recover"}, "unexpected argument"},
		"root while serving":             {[]string{"-root", "/tmp/r"}, "-root requires -enroll-admin"},
		"lock fd while serving":          {[]string{"-lock-fd", "9"}, "-lock-fd requires -enroll-admin"},
		"server flag with admin":         {[]string{"-enroll-admin", "-https3", "recover"}, "-https3 cannot be used with -enroll-admin"},
	} {
		var output bytes.Buffer
		_, err := parseFlags(test.args, &output)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: error %v does not mention %q", name, err, test.want)
		}
		if !strings.Contains(output.String(), test.want) || !strings.Contains(output.String(), "Usage") {
			t.Fatalf("%s: printed %q", name, output.String())
		}
	}
}

// -enroll-admin passes the operation, its flags and its operand on.
func TestEnrollAdminArguments(t *testing.T) {
	opts, err := parseFlags([]string{"-enroll-admin", "-root", "/tmp/r", "-lock-fd", "9", "code-add", "-max", "5", "home"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if opts.admin != (adminOptions{root: "/tmp/r", lockFD: 9}) || strings.Join(opts.adminArgs, " ") != "code-add -max 5 home" {
		t.Fatalf("admin %+v, arguments %q", opts.admin, opts.adminArgs)
	}
	opts, err = parseFlags([]string{"-enroll-admin", "recover"}, io.Discard)
	if err != nil || opts.admin != (adminOptions{lockFD: -1}) {
		t.Fatalf("defaults %+v, %v", opts.admin, err)
	}
	if opts, err := parseFlags(nil, io.Discard); err != nil || opts.adminArgs != nil {
		t.Fatalf("serve mode has admin arguments: %v", err)
	}
}

// The TCP carrier and cover flags (C T11): defaults never fail, explicit
// values are checked.
func TestCarrierAndCoverFlags(t *testing.T) {
	opts, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.tcpCarrier || opts.tcpCarrierSet || opts.coverMaxLevel != 2 || opts.coverMaxLevelSet ||
		opts.coverMaxMbps != 32 || opts.coverMaxMbpsSet {
		t.Fatalf("unexpected defaults %+v", opts)
	}
	t.Setenv(keyEnvironment, encodedKey(1))
	t.Setenv(credentialsDirs, "")
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"carrier without decoy": {[]string{"-https3", "-tcp-carrier", "-tcp-decoy=false"}, "-tcp-carrier requires -tcp-decoy"},
		"carrier without h3":    {[]string{"-tcp-carrier=true"}, "-tcp-carrier requires -https3"},
		"level 3":               {[]string{"-https3", "-cover-max-level", "3"}, "-cover-max-level must be"},
		"level -1":              {[]string{"-https3", "-cover-max-level", "-1"}, "-cover-max-level must be"},
		"no cover rate":         {[]string{"-https3", "-cover-max-mbps", "0"}, "-cover-max-mbps must be"},
		"cover rate too high":   {[]string{"-https3", "-cover-max-mbps", "10001"}, "-cover-max-mbps must be"},
		"level without h3":      {[]string{"-cover-max-level", "1"}, "require -https3"},
		"rate without h3":       {[]string{"-cover-max-mbps", "8"}, "require -https3"},
		"bbr without h3":        {[]string{"-bbr"}, "-bbr requires -https3"},
	} {
		opts, err := parseFlags(test.args, io.Discard)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := run(t.Context(), opts); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: error %v does not mention %q", name, err, test.want)
		}
	}
}

func TestRunStartsAndStops(t *testing.T) {
	t.Setenv(keyEnvironment, "")
	t.Setenv(credentialsDirs, "")
	keyFile := writeKeyFile(t, 0o600, encodedKey(1)+"\n"+encodedKey(2)+"\n")
	cert, key := writeCertificate(t)
	for name, args := range map[string][]string{
		"raw v3":     {"-listen", "127.0.0.1:0", "-key-file", keyFile},
		"raw legacy": {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-envelope-version", "1"},
		"https3":     {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-https3", "-tls-cert", cert, "-tls-key", key},
		"https3 bbr": {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-https3", "-tls-cert", cert, "-tls-key", key, "-bbr"},
		"https3 udp": {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-https3", "-tls-cert", cert, "-tls-key", key, "-tcp-decoy=false"},
		"https3 decoy only": {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-https3", "-tls-cert", cert, "-tls-key", key,
			"-tcp-carrier=false", "-cover-max-level", "0", "-cover-max-mbps", "1"},
		"https3 udp, carrier off": {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-https3", "-tls-cert", cert, "-tls-key", key,
			"-tcp-decoy=false", "-tcp-carrier=false", "-cover-max-level", "1", "-cover-max-mbps", "10000"},
		"raw, carrier off": {"-listen", "127.0.0.1:0", "-key-file", keyFile, "-tcp-carrier=false"},
	} {
		// The relay binds TCP on its UDP port's number (-tcp-decoy, -tcp-carrier), which another test or process may
		// hold: each attempt listens on a port free for both, and only a bind refused at startup takes a new one.
		for attempt := 1; ; attempt++ {
			listen := slices.Clone(args)
			listen[slices.Index(listen, "127.0.0.1:0")] = freeTCPUDPAddr(t)
			err := startAndStop(t, listen)
			if err == nil {
				break
			}
			if !errors.Is(err, syscall.EADDRINUSE) || attempt == 5 {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
}

// startAndStop runs the relay with args for 200 ms and stops it; an error says how it failed.
func startAndStop(t *testing.T, args []string) error {
	t.Helper()
	opts, err := parseFlags(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, opts) }()
	select {
	case err := <-done:
		return fmt.Errorf("relay stopped early: %w", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("relay stopped with an error (not a startup bind): %v", err)
		}
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("relay did not stop")
	}
}

// freeTCPUDPAddr returns a loopback address whose port was free for both TCP and UDP when it returned.
func freeTCPUDPAddr(t *testing.T) string {
	t.Helper()
	for range 100 {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := udp.LocalAddr().String()
		tcp, err := net.Listen("tcp", addr)
		udp.Close()
		if err == nil {
			tcp.Close()
			return addr
		}
	}
	t.Fatal("no port free for both TCP and UDP")
	return ""
}

func writeCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
