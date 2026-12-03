package modules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits and versions of the module system.
const (
	// CoreVersion is the version of this module system. An index entry whose minCore is larger is not offered.
	// Version 2 reads BoundsVersion 2 packages (MinCoreFor).
	CoreVersion = 2
	// BoundsVersion is the highest version of the bounds and case schema this core enforces. Each module accepts
	// packages up to its own bounds version (at most this one); a package built for a larger one is refused.
	// Version 2 adds optional payload files, case sites and proof digests.
	BoundsVersion = 2
	// IndexVersion is the index format version.
	IndexVersion = 1

	MaxIndexSize     = 256 << 10
	MaxSignatureSize = 1 << 10
	MaxPackageSize   = 8 << 20
	MaxIndexEntries  = 256
	maxTitle         = 64   // runes
	maxNotes         = 1000 // runes
	maxVersion       = 1 << 30
)

// SourceDefault is the base URL the app fetches index.json, index.json.sig and the packages from. Moving the source
// (to Cloudflare R2, for example) changes only this constant.
const SourceDefault = "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/"

// Index is index.json: the signed list of published module versions.
type Index struct {
	V int `json:"v"`
	// Seq increases with every published index; the app refuses an index with a smaller seq than one it accepted.
	Seq uint64 `json:"seq"`
	// Issued and Expires are RFC 3339 times; the app refuses an index past Expires.
	Issued  time.Time    `json:"issued"`
	Expires time.Time    `json:"expires"`
	Modules []IndexEntry `json:"modules"`
}

// IndexEntry is one published package.
type IndexEntry struct {
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	Notes   string `json:"notes"`
	// File is the package's path relative to the source, "packages/<name>".
	File string `json:"file"`
	Size int64  `json:"size"`
	// SHA256 is the package's SHA-256, in lowercase hexadecimal.
	SHA256 string `json:"sha256"`
	// MinCore is the smallest CoreVersion that can use the package.
	MinCore int `json:"minCore"`
	// Cases and RequiredCases count the package's evaluation cases.
	Cases         int `json:"cases"`
	RequiredCases int `json:"requiredCases"`
}

var (
	idPattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	filePattern = regexp.MustCompile(`^packages/[a-z0-9][a-z0-9._-]{0,95}$`)
	hexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseIndex decodes and checks an index. Unknown fields are ignored, so a later index format can add some; entries
// for module ids this core does not know are kept and ignored by the registry.
func ParseIndex(data []byte) (*Index, error) {
	if len(data) > MaxIndexSize {
		return nil, ErrTooLarge.with("更新索引")
	}
	var index Index
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&index); err != nil {
		return nil, ErrFormat.with("更新索引")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrFormat.with("更新索引")
	}
	if err := index.check(); err != nil {
		return nil, ErrFormat.with("更新索引：" + err.Error())
	}
	return &index, nil
}

func (index *Index) check() error {
	if index.V != IndexVersion {
		return errors.New("版本不受支持")
	}
	if index.Seq == 0 || index.Issued.IsZero() || index.Expires.Before(index.Issued) {
		return errors.New("序号或时间无效")
	}
	if len(index.Modules) > MaxIndexEntries {
		return errors.New("条目过多")
	}
	seen := map[[2]any]bool{}
	for _, e := range index.Modules {
		if !idPattern.MatchString(e.ID) || e.Version < 1 || e.Version > maxVersion || !filePattern.MatchString(e.File) ||
			strings.Contains(e.File, "..") || e.Size < 1 || e.Size > MaxPackageSize || !hexPattern.MatchString(e.SHA256) ||
			e.MinCore < 1 || e.Cases < 0 || e.RequiredCases < 0 || e.RequiredCases > e.Cases ||
			utf8.RuneCountInString(e.Title) > maxTitle || utf8.RuneCountInString(e.Notes) > maxNotes {
			return errors.New("条目无效")
		}
		key := [2]any{e.ID, e.Version}
		if seen[key] {
			return errors.New("条目重复")
		}
		seen[key] = true
	}
	return nil
}

// entry returns the index's entry for id and version.
func (index *Index) entry(id string, version int64) (IndexEntry, bool) {
	for _, e := range index.Modules {
		if e.ID == id && e.Version == version {
			return e, true
		}
	}
	return IndexEntry{}, false
}

// lists reports whether the index has an entry for rec's module and version with rec's hash.
func (index *Index) lists(rec packageRecord) bool {
	e, ok := index.entry(rec.ID, rec.Version)
	return ok && e.SHA256 == rec.SHA256
}

// VerifyIndex checks the signature over data with keys, decodes the index and checks that it has not expired at now.
// It does not check the rollback rule, which needs the registry's state.
func VerifyIndex(keys []TrustedKey, data, signature []byte, now time.Time) (*Index, error) {
	if len(data) > MaxIndexSize {
		return nil, ErrTooLarge.with("更新索引")
	}
	if err := VerifySignature(keys, data, signature); err != nil {
		return nil, err
	}
	index, err := ParseIndex(data)
	if err != nil {
		return nil, err
	}
	if now.After(index.Expires) {
		return nil, ErrExpired
	}
	return index, nil
}

// sha256Hex returns the lowercase hexadecimal SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// decodeStrict decodes exactly one JSON value into v, refusing unknown fields and trailing data.
func decodeStrict(data []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// encodeJSON encodes v indented, without HTML escaping, with a final newline: the stable layout the CLI writes.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeIndex checks an index and writes it in the stable layout the CLI publishes.
func EncodeIndex(index *Index) ([]byte, error) {
	if err := index.check(); err != nil {
		return nil, err
	}
	data, err := encodeJSON(index)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxIndexSize {
		return nil, ErrTooLarge.with("更新索引")
	}
	return data, nil
}
