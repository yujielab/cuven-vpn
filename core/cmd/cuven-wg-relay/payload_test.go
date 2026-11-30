package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

const testPin = "6fb70382ae6e98f5483059e5cf5ef71f167016f420214327181a25689f16b872"

// writeSecret writes a key file in a new directory with mode 0600.
func writeSecret(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type payloadFixture struct {
	privateKey, presharedKey, relayKey, serverKey string
	args                                          []string
}

func newPayloadFixture(t *testing.T) payloadFixture {
	f := payloadFixture{
		privateKey:   encodedKey(1),
		presharedKey: encodedKey(2),
		relayKey:     encodedKey(3),
		serverKey:    encodedKey(4),
	}
	f.args = []string{
		"-client-payload",
		"-payload-host", "203.0.113.10",
		"-payload-pin", testPin,
		"-payload-name", "iphone",
		"-payload-address", "10.66.66.2/32",
		"-payload-address", "fd66:66::2/128",
		"-payload-server-public-key", f.serverKey,
		// wg genkey and -generate-key end their output with a line break.
		"-payload-private-key-file", writeSecret(t, f.privateKey+"\n"),
		"-payload-preshared-key-file", writeSecret(t, f.presharedKey+"\n"),
		"-payload-relay-key-file", writeSecret(t, f.relayKey+"\n"),
	}
	return f
}

func (f payloadFixture) secrets() []string {
	return []string{f.privateKey, f.presharedKey, f.relayKey}
}

func runPayload(t *testing.T, args ...string) (string, error) {
	t.Helper()
	opts, err := parseFlags(args, io.Discard)
	if err != nil {
		return "", err
	}
	if opts.mode != modeClientPayload {
		t.Fatalf("mode %q, want -client-payload", opts.mode)
	}
	var out bytes.Buffer
	err = writeClientPayload(opts.payload, &out)
	return out.String(), err
}

func TestClientPayload(t *testing.T) {
	f := newPayloadFixture(t)
	out, err := runPayload(t, f.args...)
	if err != nil {
		t.Fatal(err)
	}
	line, ok := strings.CutSuffix(out, "\n")
	if !ok || strings.Contains(line, "\n") {
		t.Fatalf("output %q is not one line", out)
	}
	got, err := cuvenpayload.Decode(line)
	if err != nil {
		t.Fatal(err)
	}
	want := cuvenpayload.Payload{
		Version: 1, Type: "wg", Name: "iphone", Host: "203.0.113.10", Port: 443, CertificatePin: testPin,
		PrivateKey: f.privateKey, PeerPublicKey: f.serverKey, PresharedKey: f.presharedKey, RelayKey: f.relayKey,
		Addresses: []string{"10.66.66.2/32", "fd66:66::2/128"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("payload %v, want %v", got, want)
	}

	// The CA certificate form: a server name instead of a pin, another
	// port, no preshared key and no name.
	args := []string{
		"-client-payload", "-payload-host", "2001:db8::10", "-payload-port", "8443", "-payload-sni", "relay.example.com",
		"-payload-address", "10.66.66.3/32", "-payload-server-public-key", f.serverKey,
		"-payload-private-key-file", writeSecret(t, f.privateKey), // no line break
		"-payload-relay-key-file", writeSecret(t, strings.TrimRight(f.relayKey, "=")+"\r\n"),
	}
	out, err = runPayload(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	got, err = cuvenpayload.Decode(strings.TrimSuffix(out, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerName != "relay.example.com" || got.CertificatePin != "" || got.Port != 8443 || got.Host != "2001:db8::10" ||
		got.PresharedKey != "" || got.Name != "" || got.RelayKey != f.relayKey {
		t.Fatalf("payload %v", got)
	}
}

func TestClientPayloadSecretFiles(t *testing.T) {
	f := newPayloadFixture(t)
	withFile := func(flag, path string) []string {
		args := append([]string(nil), f.args...)
		for i := range args {
			if args[i] == flag {
				args[i+1] = path
				return args
			}
		}
		t.Fatalf("no flag %s", flag)
		return nil
	}
	secret := f.privateKey
	for name, test := range map[string]struct {
		path string
		mode os.FileMode
		want string
	}{
		"group readable": {path: writeSecret(t, secret+"\n"), mode: 0o640, want: "group or others"},
		"world readable": {path: writeSecret(t, secret+"\n"), mode: 0o604, want: "group or others"},
		"group writable": {path: writeSecret(t, secret+"\n"), mode: 0o620, want: "group or others"},
		"two lines":      {path: writeSecret(t, secret+"\n"+secret+"\n"), mode: 0o600, want: "one 32-byte"},
		"comment":        {path: writeSecret(t, secret+" # iphone\n"), mode: 0o600, want: "one 32-byte"},
		"leading space":  {path: writeSecret(t, " "+secret+"\n"), mode: 0o600, want: "one 32-byte"},
		"two newlines":   {path: writeSecret(t, secret+"\n\n"), mode: 0o600, want: "one 32-byte"},
		"short key":      {path: writeSecret(t, base64.StdEncoding.EncodeToString(testKey(9)[:31])+"\n"), mode: 0o600, want: "one 32-byte"},
		"zero key":       {path: writeSecret(t, base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), mode: 0o600, want: "one 32-byte"},
		"empty":          {path: writeSecret(t, ""), mode: 0o600, want: "one 32-byte"},
		"too large":      {path: writeSecret(t, strings.Repeat(secret, 8)), mode: 0o600, want: "too large"},
		"directory":      {path: t.TempDir(), mode: 0o700, want: "regular file"},
		"missing":        {path: filepath.Join(t.TempDir(), "missing"), mode: 0, want: "no such file"},
	} {
		if test.mode != 0 {
			if err := os.Chmod(test.path, test.mode); err != nil {
				t.Fatal(err)
			}
		}
		for _, flag := range []string{"-payload-private-key-file", "-payload-preshared-key-file", "-payload-relay-key-file"} {
			out, err := runPayload(t, withFile(flag, test.path)...)
			if err == nil {
				t.Fatalf("%s %s: printed %q", name, flag, out)
			}
			if !strings.HasPrefix(err.Error(), flag+": ") || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%s %s: error %v does not mention %q", name, flag, err, test.want)
			}
			for _, value := range append(f.secrets(), secret[:12]) {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("%s %s: error exposes key material: %v", name, flag, err)
				}
			}
			if out != "" {
				t.Fatalf("%s %s: printed output with an error", name, flag)
			}
		}
	}
	// A symbolic link to a private regular file is read like the file.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(writeSecret(t, f.relayKey+"\n"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := runPayload(t, withFile("-payload-relay-key-file", link)...); err != nil {
		t.Fatal(err)
	}
}

func TestClientPayloadRejectsInvalidFlags(t *testing.T) {
	f := newPayloadFixture(t)
	without := func(flag string) []string {
		var args []string
		for i := 0; i < len(f.args); i++ {
			if f.args[i] == flag {
				i++
				continue
			}
			args = append(args, f.args[i])
		}
		return args
	}
	replaced := func(flag, value string) []string {
		args := append([]string(nil), f.args...)
		for i := range args {
			if args[i] == flag {
				args[i+1] = value
			}
		}
		return args
	}
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"no host":           {without("-payload-host"), "requires -payload-host"},
		"no server key":     {without("-payload-server-public-key"), "requires -payload-server-public-key"},
		"no private key":    {without("-payload-private-key-file"), "requires -payload-private-key-file"},
		"no relay key":      {without("-payload-relay-key-file"), "requires -payload-relay-key-file"},
		"no address":        {without("-payload-address"), "requires -payload-address"},
		"no pin or sni":     {without("-payload-pin"), "-payload-sni or -payload-pin"},
		"host name":         {replaced("-payload-host", "relay.example.com"), "-payload-host: "},
		"bracketed host":    {replaced("-payload-host", "[2001:db8::10]"), "-payload-host: "},
		"port 0":            {append(f.args, "-payload-port", "0"), "-payload-port: "},
		"port 65536":        {append(f.args, "-payload-port", "65536"), "-payload-port: "},
		"uppercase pin":     {replaced("-payload-pin", strings.ToUpper(testPin)), "-payload-pin: "},
		"short pin":         {replaced("-payload-pin", testPin[:63]), "-payload-pin: "},
		"invalid name":      {replaced("-payload-name", "my iphone"), "-payload-name: "},
		"invalid address":   {replaced("-payload-address", "10.66.66.2"), "-payload-address: "},
		"invalid sni":       {append(f.args, "-payload-sni", "Relay.example.com"), "-payload-sni: "},
		"invalid publickey": {replaced("-payload-server-public-key", encodedKey(4)[:43]), "-payload-server-public-key: "},
		"three addresses":   {append(f.args, "-payload-address", "10.66.67.2/32"), "-payload-address: "},
	} {
		out, err := runPayload(t, test.args...)
		if err == nil {
			t.Fatalf("%s: printed %q", name, out)
		}
		if !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: error %v does not mention %q", name, err, test.want)
		}
		for _, secret := range f.secrets() {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("%s: error exposes key material: %v", name, err)
			}
		}
	}
	// Secrets are never accepted as flag values.
	for _, flag := range []string{"-payload-private-key", "-payload-preshared-key", "-payload-relay-key"} {
		if _, err := parseFlags(append(f.args, flag, encodedKey(5)), io.Discard); err == nil {
			t.Fatalf("accepted %s", flag)
		}
	}
}
