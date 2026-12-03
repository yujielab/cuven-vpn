// Command cuven-bulletin makes DESIGN15 I9's sealed endpoint bulletins (实验性; see package bulletin). The work is
// split so no machine holds both secrets:
//
//	cuven-bulletin keygen -out signer.key                 # once, on the owner's offline computer
//	cuven-bulletin seal -relay-key-file K -seq N -days D -endpoint IP:PORT ... -out NAME.sealed   # on the VPS
//	cuven-bulletin sign -key signer.key -in NAME.sealed [-name NAME] -out NAME                     # owner's computer
//
// then upload NAME to <module source>bulletins/NAME on the R2 store, overwriting the previous object (never to a
// git repository: its history would keep every past address). The signer's public key (printed by keygen) must
// be built into the app before clients accept its bulletins.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/bulletin"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-bulletin:", err)
		os.Exit(1)
	}
}

type endpoints []netip.AddrPort

func (e *endpoints) String() string { return fmt.Sprint(*e) }
func (e *endpoints) Set(v string) error {
	addr, err := netip.ParseAddrPort(v)
	if err != nil {
		return err
	}
	*e = append(*e, addr)
	return nil
}

func run(args []string, out io.Writer, now func() time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: cuven-bulletin keygen|seal|sign [flags]")
	}
	fs := flag.NewFlagSet("cuven-bulletin "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	switch args[0] {
	case "keygen":
		path := fs.String("out", "", "file for the new signing key (written with mode 0600)")
		if err := fs.Parse(args[1:]); err != nil || *path == "" {
			return errors.New("keygen needs -out")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		defer clear(priv)
		if err := writeNew(*path, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n")); err != nil {
			return err
		}
		id := bulletin.KeyID(pub)
		fmt.Fprintf(out, "public key %s (key id %x); keep %s offline\n", base64.StdEncoding.EncodeToString(pub), id, *path)
		return nil
	case "seal":
		keyFile := fs.String("relay-key-file", "", "file with the device's base64 relay key")
		seq := fs.Uint64("seq", 0, "sequence number, higher than every earlier bulletin of this device")
		days := fs.Int("days", 14, "days until the bulletin expires, 1 to 30")
		outPath := fs.String("out", "", "file for the sealed bulletin (default NAME.sealed)")
		var list endpoints
		fs.Var(&list, "endpoint", "an IP:port the relay answers on (repeatable)")
		if err := fs.Parse(args[1:]); err != nil || *keyFile == "" || *seq == 0 || *days < 1 || *days > 30 {
			return errors.New("seal needs -relay-key-file, -seq above 0, -days 1 to 30 and -endpoint")
		}
		rk, err := readBase64(*keyFile, 32)
		if err != nil {
			return err
		}
		defer clear(rk)
		issued := now().Truncate(time.Second)
		sealed, err := bulletin.Seal(rk, bulletin.Bulletin{Seq: *seq, Issued: issued,
			Expires: issued.Add(time.Duration(*days) * 24 * time.Hour), Endpoints: list})
		if err != nil {
			return err
		}
		name := bulletin.Name(rk)
		path := *outPath
		if path == "" {
			path = name + ".sealed"
		}
		if err := writeNew(path, sealed); err != nil {
			return err
		}
		fmt.Fprintf(out, "sealed %s (%d endpoints, seq %d); sign it on the owner's computer\n", path, len(list), *seq)
		return nil
	case "sign":
		keyPath := fs.String("key", "", "the signing key file from keygen")
		in := fs.String("in", "", "the sealed bulletin NAME.sealed")
		nameFlag := fs.String("name", "", "the bulletin's name, 32 hex characters (default from a NAME.sealed file name)")
		outPath := fs.String("out", "", "file for the object to upload (default NAME)")
		if err := fs.Parse(args[1:]); err != nil || *keyPath == "" || *in == "" {
			return errors.New("sign needs -key and -in")
		}
		name := *nameFlag
		if name == "" {
			name = strings.TrimSuffix(filepath.Base(*in), ".sealed")
			if name == filepath.Base(*in) {
				name = ""
			}
		}
		if !validName(name) {
			return errors.New("sign needs -name: the bulletin name seal printed (32 hex characters), unless -in is NAME.sealed")
		}
		seed, err := readBase64(*keyPath, ed25519.SeedSize)
		if err != nil {
			return err
		}
		defer clear(seed)
		priv := ed25519.NewKeyFromSeed(seed)
		defer clear(priv)
		sealed, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		object, err := bulletin.Sign(priv, name, sealed)
		if err != nil {
			return err
		}
		path := *outPath
		if path == "" {
			path = filepath.Join(filepath.Dir(*in), name)
		}
		if err := os.WriteFile(path, object, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "signed %s; upload it to <module source>bulletins/%s, replacing the old one\n", path, name)
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func readBase64(path string, size int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != size {
		return nil, fmt.Errorf("%s does not hold one base64 key", path)
	}
	return key, nil
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// validName reports whether name has the form of bulletin.Name: 32 lowercase hex characters.
func validName(name string) bool {
	if len(name) != 32 {
		return false
	}
	for _, c := range name {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
