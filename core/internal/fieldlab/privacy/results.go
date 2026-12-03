//go:build fieldlab

package privacy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Results is one measurement run as written to its JSON file: the commit and every executed binary's SHA-256 (by
// name), then the rows.
type Results struct {
	Commit   string            `json:"commit"`
	Binaries map[string]string `json:"binaries"`
	Rows     []*Measured       `json:"rows"`
}

// LoadResults reads a results file; a bare array of rows (the first committed run) loads with no hashes.
func LoadResults(path string) (*Results, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Results
	if strings.HasPrefix(strings.TrimSpace(string(data)), "[") {
		err = json.Unmarshal(data, &r.Rows)
	} else {
		err = json.Unmarshal(data, &r)
	}
	return &r, err
}

// Write writes r to path.
func (r *Results) Write(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// HeadCommit is the checkout's commit (with "+dirty" when the work tree has changes).
func HeadCommit() string {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	if st, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(strings.TrimSpace(string(st))) > 0 {
		c += "+dirty"
	}
	return c
}

// FileHash is the SHA-256 of the file at path ("" when unreadable).
func FileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

// executable is the running test binary's path.
func executable() string {
	p, _ := os.Executable()
	return p
}
