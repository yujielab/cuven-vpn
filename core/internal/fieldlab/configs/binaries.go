//go:build fieldlab

package configs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// Pinned are the binaries the configurations run that versions.txt pins (built from source by tlab); everything
// else a Command names is a system tool (ip, rm, certutil) taken from PATH.
var Pinned = map[string]bool{
	"sing-box": true, "xray": true, "hysteria": true, "amneziawg-go": true, "awg": true, "wireguard": true,
	"caddy-naive": true, "naive": true,
}

// Resolve returns the path of binary name: a pinned binary must be in bin (there is no fallback to PATH); a system
// tool is returned as is for PATH.
func Resolve(bin, name string) (string, error) {
	if filepath.IsAbs(name) || !Pinned[name] {
		return name, nil
	}
	p := filepath.Join(bin, name)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("configs: pinned binary %s is not in %s", name, bin)
	}
	return p, nil
}

// Hashes returns the SHA-256 of every pinned binary in bin, by name: each run records what it executed.
func Hashes(bin string) map[string]string {
	out := map[string]string{}
	for name := range Pinned {
		f, err := os.Open(filepath.Join(bin, name))
		if err != nil {
			continue
		}
		h := sha256.New()
		io.Copy(h, f)
		f.Close()
		out[name] = hex.EncodeToString(h.Sum(nil))
	}
	return out
}

// HashLines renders Hashes for a table header, sorted.
func HashLines(hashes map[string]string) []string {
	var lines []string
	for name, h := range hashes {
		lines = append(lines, name+" sha256 "+h)
	}
	sort.Strings(lines)
	return lines
}
