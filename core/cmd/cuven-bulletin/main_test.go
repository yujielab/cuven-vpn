package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/bulletin"
)

// TestSealSignOpen runs the three steps as the owner would and opens the result as the client does.
func TestSealSignOpen(t *testing.T) {
	dir := t.TempDir()
	now := func() time.Time { return time.Now() }
	var out bytes.Buffer
	signer := filepath.Join(dir, "signer.key")
	if err := run([]string{"keygen", "-out", signer}, &out, now); err != nil {
		t.Fatal(err)
	}
	pubText := strings.Fields(out.String())[2]
	pub, _ := base64.StdEncoding.DecodeString(pubText)
	if info, _ := os.Stat(signer); info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", info.Mode())
	}
	rk := bytes.Repeat([]byte{7}, 32)
	keyFile := filepath.Join(dir, "rk")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(rk)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(dir, bulletin.Name(rk)+".sealed")
	if err := run([]string{"seal", "-relay-key-file", keyFile, "-seq", "3", "-days", "7", "-endpoint", "203.0.113.4:443",
		"-out", sealed}, &out, now); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"sign", "-key", signer, "-in", sealed}, &out, now); err != nil {
		t.Fatal(err)
	}
	object, err := os.ReadFile(filepath.Join(dir, bulletin.Name(rk)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := bulletin.NewVerifier(rk, []ed25519.PublicKey{pub}).Open(object)
	if err != nil || b.Seq != 3 || len(b.Endpoints) != 1 {
		t.Fatalf("%+v, %v", b, err)
	}
	// A sealed file under another name needs -name.
	renamed := filepath.Join(dir, "upload.bin")
	data, _ := os.ReadFile(sealed)
	if err := os.WriteFile(renamed, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"sign", "-key", signer, "-in", renamed}, &out, now); err == nil ||
		!strings.Contains(err.Error(), "-name") {
		t.Fatalf("sign without a name: %v", err)
	}
	named := filepath.Join(dir, "named")
	if err := run([]string{"sign", "-key", signer, "-in", renamed, "-name", bulletin.Name(rk), "-out", named},
		&out, now); err != nil {
		t.Fatal(err)
	}
	if object, _ := os.ReadFile(named); func() error {
		_, err := bulletin.NewVerifier(rk, []ed25519.PublicKey{pub}).Open(object)
		return err
	}() != nil {
		t.Fatal("the -name object does not open")
	}
	// Refusals: no endpoint, over 30 days, an existing output file, a malformed name.
	for _, args := range [][]string{
		{"sign", "-key", signer, "-in", renamed, "-name", "NOT-HEX"},
		{"seal", "-relay-key-file", keyFile, "-seq", "4"},
		{"seal", "-relay-key-file", keyFile, "-seq", "4", "-days", "31", "-endpoint", "203.0.113.4:443"},
		{"keygen", "-out", signer},
		{"bogus"},
	} {
		if err := run(args, &out, now); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}
