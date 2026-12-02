// Command cuven-module builds, signs and checks the module packages the app downloads (SPEC11 §3, package
// core/modules). It never runs as part of the app. See modules/README.md at the repository root.
//
//	cuven-module keygen -out DIR
//	cuven-module pack   -manifest modules/src/<id>/module.json -out modules/packages/<id>-<version>.json
//	cuven-module index  -packages modules/packages -seq N [-issued RFC3339] [-days 365] -out modules/index.json
//	cuven-module sign   -key DIR/cuven-module-<key id>.key -index modules/index.json [-out modules/index.json.sig]
//	cuven-module verify -dir modules [-pub BASE64]... [-now RFC3339]
//
// keygen writes a new Ed25519 private key (mode 0600, never overwritten) and prints its public key and key id,
// which go into core/modules/trust.go. The private key never enters the repository.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/modules"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-module:", err)
		os.Exit(1)
	}
}

const usage = "usage: cuven-module keygen|pack|index|sign|verify [flags] (see modules/README.md)"

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command, args := args[0], args[1:]
	switch command {
	case "keygen":
		return keygen(args, stdout)
	case "pack":
		return pack(args, stdout)
	case "index":
		return index(args, stdout)
	case "sign":
		return sign(args, stdout)
	case "verify":
		return verify(args, stdout)
	default:
		return errors.New(usage)
	}
}

func newFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet("cuven-module "+name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

// keyFile is the private key file: {"v":1,"key":"<key id>","private":"<base64 Ed25519 seed>"}.
type keyFile struct {
	V       int    `json:"v"`
	Key     string `json:"key"`
	Private []byte `json:"private"`
}

func keygen(args []string, stdout io.Writer) error {
	flags := newFlags("keygen")
	out := flags.String("out", "", "directory for the key files")
	if err := flags.Parse(args); err != nil || *out == "" || flags.NArg() != 0 {
		return errors.New("usage: cuven-module keygen -out DIR")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	id := modules.KeyID(public)
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	encoded, _ := json.Marshal(keyFile{V: 1, Key: id, Private: private.Seed()})
	keyPath := filepath.Join(*out, "cuven-module-"+id+".key")
	if err := writeNew(keyPath, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	publicText := base64.StdEncoding.EncodeToString(public)
	if err := writeNew(filepath.Join(*out, "cuven-module-"+id+".pub"), []byte(publicText+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key id: %s\npublic key: %s\nprivate key: %s\n", id, publicText, keyPath)
	return nil
}

// writeNew creates path with data and mode, and fails if it exists.
func writeNew(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func readKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others; chmod 600 it", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var key keyFile
	if err := json.Unmarshal(data, &key); err != nil || key.V != 1 || len(key.Private) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a cuven-module private key", path)
	}
	private := ed25519.NewKeyFromSeed(key.Private)
	if modules.KeyID(private.Public().(ed25519.PublicKey)) != key.Key {
		return nil, fmt.Errorf("%s: key id does not match the key", path)
	}
	return private, nil
}

// sourceManifest is pack's input: the manifest, the payload files (name → path relative to the manifest file) and
// the cases.
type sourceManifest struct {
	modules.Manifest
	Files map[string]string `json:"files"`
	Cases []modules.Case    `json:"cases"`
}

func pack(args []string, stdout io.Writer) error {
	flags := newFlags("pack")
	manifestPath := flags.String("manifest", "", "source manifest (JSON)")
	out := flags.String("out", "", "package file to write")
	if err := flags.Parse(args); err != nil || *manifestPath == "" || *out == "" || flags.NArg() != 0 {
		return errors.New("usage: cuven-module pack -manifest FILE -out FILE")
	}
	data, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	var source sourceManifest
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&source); err != nil {
		return fmt.Errorf("%s: %w", *manifestPath, err)
	}
	files := map[string][]byte{}
	base := filepath.Dir(*manifestPath)
	for name, path := range source.Files {
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		if files[name], err = os.ReadFile(path); err != nil {
			return err
		}
	}
	p, err := modules.NewPackage(source.Manifest, files, source.Cases)
	if err != nil {
		return fmt.Errorf("%s: %w", *manifestPath, err)
	}
	if err := modules.ValidatePackage(p); err != nil {
		return fmt.Errorf("%s: %w", *manifestPath, err)
	}
	encoded, err := modules.EncodePackage(p)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, encoded, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s v%d: %d bytes, %d cases\n", p.Manifest.ID, p.Manifest.Version, len(encoded), len(p.Cases))
	return nil
}

func index(args []string, stdout io.Writer) error {
	flags := newFlags("index")
	packages := flags.String("packages", "", "directory of package files")
	seq := flags.Uint64("seq", 0, "index sequence number, one more than the last published")
	issuedText := flags.String("issued", "", "issue time, RFC 3339 (default now)")
	days := flags.Int("days", 365, "days until the index expires")
	out := flags.String("out", "", "index file to write")
	if err := flags.Parse(args); err != nil || *packages == "" || *seq == 0 || *out == "" || *days < 1 || flags.NArg() != 0 {
		return errors.New("usage: cuven-module index -packages DIR -seq N [-issued RFC3339] [-days N] -out FILE")
	}
	issued := time.Now()
	if *issuedText != "" {
		var err error
		if issued, err = time.Parse(time.RFC3339, *issuedText); err != nil {
			return err
		}
	}
	issued = issued.UTC().Truncate(time.Second)
	idx := &modules.Index{V: modules.IndexVersion, Seq: *seq, Issued: issued, Expires: issued.AddDate(0, 0, *days), Modules: []modules.IndexEntry{}}
	entries, err := os.ReadDir(*packages)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(*packages, e.Name()))
		if err != nil {
			return err
		}
		entry, err := modules.EntryFor(data, "packages/"+e.Name())
		if err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
		idx.Modules = append(idx.Modules, entry)
	}
	sort.Slice(idx.Modules, func(i, j int) bool {
		a, b := idx.Modules[i], idx.Modules[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Version < b.Version
	})
	encoded, err := modules.EncodeIndex(idx)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, encoded, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "index seq %d: %d packages, expires %s\n", idx.Seq, len(idx.Modules), idx.Expires.Format(time.RFC3339))
	return nil
}

func sign(args []string, stdout io.Writer) error {
	flags := newFlags("sign")
	keyPath := flags.String("key", "", "private key file")
	indexPath := flags.String("index", "", "index file")
	out := flags.String("out", "", "signature file (default: the index path + .sig)")
	if err := flags.Parse(args); err != nil || *keyPath == "" || *indexPath == "" || flags.NArg() != 0 {
		return errors.New("usage: cuven-module sign -key FILE -index FILE [-out FILE]")
	}
	if *out == "" {
		*out = *indexPath + ".sig"
	}
	private, err := readKey(*keyPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*indexPath)
	if err != nil {
		return err
	}
	if _, err := modules.ParseIndex(data); err != nil {
		return err
	}
	if err := os.WriteFile(*out, modules.Sign(private, data), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %s with key %s\n", *indexPath, modules.KeyID(private.Public().(ed25519.PublicKey)))
	return nil
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func verify(args []string, stdout io.Writer) error {
	flags := newFlags("verify")
	dir := flags.String("dir", "", "published module directory (index.json, index.json.sig, packages/)")
	var publics stringList
	flags.Var(&publics, "pub", "trusted public key, standard base64 (repeatable; default: the keys pinned in the app)")
	nowText := flags.String("now", "", "check expiry at this RFC 3339 time instead of now")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() != 0 {
		return errors.New("usage: cuven-module verify -dir DIR [-pub BASE64]... [-now RFC3339]")
	}
	keys := modules.PinnedKeys()
	if len(publics) > 0 {
		keys = nil
		for _, text := range publics {
			public, err := modules.ParsePublicKey(text)
			if err != nil {
				return err
			}
			keys = append(keys, modules.TrustedKey{ID: modules.KeyID(public), Public: public})
		}
	}
	now := time.Now()
	if *nowText != "" {
		var err error
		if now, err = time.Parse(time.RFC3339, *nowText); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(filepath.Join(*dir, "index.json"))
	if err != nil {
		return err
	}
	signature, err := os.ReadFile(filepath.Join(*dir, "index.json.sig"))
	if err != nil {
		return err
	}
	idx, err := modules.VerifyIndex(keys, data, signature, now)
	if err != nil {
		return fmt.Errorf("index.json: %w", err)
	}
	fmt.Fprintf(stdout, "index seq %d, expires %s: signature OK\n", idx.Seq, idx.Expires.Format(time.RFC3339))
	listed := map[string]bool{}
	for _, entry := range idx.Modules {
		listed[entry.File] = true
		if err := verifyEntry(*dir, entry); err != nil {
			return fmt.Errorf("%s v%d: %w", entry.ID, entry.Version, err)
		}
		fmt.Fprintf(stdout, "%s v%d: OK (%d bytes, %d cases, %d required)\n", entry.ID, entry.Version, entry.Size, entry.Cases, entry.RequiredCases)
	}
	files, _ := filepath.Glob(filepath.Join(*dir, "packages", "*"))
	for _, file := range files {
		if name := "packages/" + filepath.Base(file); !listed[name] {
			return fmt.Errorf("%s is not listed in the index", name)
		}
	}
	return nil
}

func verifyEntry(dir string, entry modules.IndexEntry) error {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.File)))
	if err != nil {
		return err
	}
	want, err := modules.EntryFor(data, entry.File)
	if err != nil {
		return err
	}
	want.MinCore = entry.MinCore
	if want != entry {
		return errors.New("the package does not match its index entry (size, hash, title, notes or cases)")
	}
	p, err := modules.ParsePackage(data)
	if err != nil {
		return err
	}
	return modules.ValidatePackage(p)
}
