//go:build fieldlab && advlab

package fieldlab

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

//go:embed versions.txt
var versionsTxt []byte

// Artifact is one pinned competitor release.
type Artifact struct {
	Name, Version, Platform, URL, SHA256, HashSource string
}

// Artifacts parses versions.txt.
func Artifacts() ([]Artifact, error) {
	var out []Artifact
	sc := bufio.NewScanner(bytes.NewReader(versionsTxt))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			return nil, fmt.Errorf("versions.txt: short line %q", line)
		}
		a := Artifact{Name: f[0], Version: f[1], Platform: f[2], URL: f[3], SHA256: f[4], HashSource: strings.Join(f[5:], " ")}
		if b, err := hex.DecodeString(a.SHA256); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("versions.txt: %s: bad SHA-256", a.Name)
		}
		if !strings.HasPrefix(a.URL, "https://github.com/") {
			return nil, fmt.Errorf("versions.txt: %s: only GitHub release URLs are fetched", a.Name)
		}
		out = append(out, a)
	}
	return out, sc.Err()
}

// Lookup returns the pinned artifact named name.
func Lookup(name string) (Artifact, bool) {
	all, err := Artifacts()
	if err != nil {
		return Artifact{}, false
	}
	for _, a := range all {
		if a.Name == name {
			return a, true
		}
	}
	return Artifact{}, false
}

// CacheDir is where artifacts are kept: $CUVEN_FIELDLAB_CACHE, else the
// user cache directory. Never inside the repository.
func CacheDir() (string, error) {
	if d := os.Getenv("CUVEN_FIELDLAB_CACHE"); d != "" {
		return d, nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "cuven-fieldlab"), nil
}

// Fetch returns the path of a's file in the cache, downloading it first if
// it is missing. The file is accepted only if its SHA-256 matches the pin; a
// cached file is re-hashed every time. Fetch never runs the file.
func Fetch(a Artifact) (string, error) {
	dir, err := CacheDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, a.Name+"-"+a.Version, filepath.Base(a.URL))
	if ok, err := hashMatches(path, a.SHA256); err == nil && ok {
		return path, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	resp, err := http.Get(a.URL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch %s: %s (a refused download is an environment change to ask for, not to route around)", a.Name, resp.Status)
	}
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 512<<20)); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	f.Close()
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		os.Remove(tmp)
		return "", fmt.Errorf("fetch %s: SHA-256 %s, pinned %s: refused", a.Name, got, a.SHA256)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, os.Chmod(path, 0o755)
}

func hashMatches(path, want string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == want, nil
}
