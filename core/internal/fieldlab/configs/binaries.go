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
	"sync"
)

// Pinned are the binaries the configurations run that versions.txt pins (built from source by tlab); everything
// else a Command names is a system tool (ip, rm, certutil) taken from PATH.
var Pinned = map[string]bool{
	"sing-box": true, "xray": true, "hysteria": true, "amneziawg-go": true, "awg": true, "wireguard": true, "wg": true,
	"caddy-naive": true, "naive": true,
}

// executed is every pinned binary Resolve handed out since ResetExecuted, by name, with its path.
var (
	executedMu sync.Mutex
	executed   = map[string]string{}
)

// ResetExecuted starts a new record of executed binaries (one per run).
func ResetExecuted() {
	executedMu.Lock()
	defer executedMu.Unlock()
	executed = map[string]string{}
}

// ExecutedHashes returns the SHA-256 of every pinned binary Resolve handed out since ResetExecuted: what the run
// executed, not merely what is in the directory.
func ExecutedHashes() map[string]string {
	executedMu.Lock()
	defer executedMu.Unlock()
	out := map[string]string{}
	for name, path := range executed {
		out[name] = fileSHA256(path)
	}
	return out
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
	executedMu.Lock()
	executed[name] = p
	executedMu.Unlock()
	return p, nil
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "unreadable"
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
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
