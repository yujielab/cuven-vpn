//go:build trackerlab

package trackerlab

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
)

// ParseShieldCatalog decodes core/shield/trackerdata's catalog.json (DESIGN13 §6: one evidence URL per service).
func ParseShieldCatalog(data []byte) (*ShieldCatalog, error) {
	var c ShieldCatalog
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("shield catalog: %w", err)
	}
	if c.V != 1 {
		return nil, fmt.Errorf("shield catalog: version %d", c.V)
	}
	return &c, nil
}

// AuditEntry is the Lab's verdict on one shield service: which of its suffixes its evidence page names in visible
// text (or code outside comments), and which it does not.
type AuditEntry struct {
	ID         uint16   `json:"id"`
	Name       string   `json:"name"`
	Evidence   string   `json:"evidence"`
	SHA256     string   `json:"sha256,omitempty"`
	Fetched    string   `json:"fetched"`
	Verified   []string `json:"verified"`
	Unverified []string `json:"unverified"`
	Error      string   `json:"error,omitempty"`
	// Lab marks a service whose names the Lab's own catalogue verifies elsewhere (by suffix), with the Lab's URL.
	Lab map[string]string `json:"lab,omitempty"`
}

// AuditReport is data/shield-audit.json.
type AuditReport struct {
	Services              int          `json:"services"`
	Suffixes              int          `json:"suffixes"`
	VerifiedSuffixes      int          `json:"verifiedSuffixes"`
	FullyVerifiedServices int          `json:"fullyVerifiedServices"`
	UnreachableEvidence   int          `json:"unreachableEvidence"`
	Entries               []AuditEntry `json:"entries"`
}

// AuditShield verifies every service of the shield's catalogue against its evidence page. Names the page does not
// show are unverified; when the Lab's own catalogue verifies one of them (same name, or a Lab endpoint inside it),
// the Lab's evidence URL is recorded beside it.
func (v *Verifier) AuditShield(ctx context.Context, shieldCat *ShieldCatalog, lab *Catalog) AuditReport {
	labURL := map[string]string{}
	if lab != nil {
		for _, s := range lab.Services {
			for _, e := range s.Evidence {
				for _, n := range e.Covers {
					labURL[n] = e.URL
				}
			}
		}
	}
	var r AuditReport
	for _, s := range shieldCat.Services {
		suffixes := append([]string(nil), s.Suffixes...)
		sort.Strings(suffixes)
		rec := v.Verify(ctx, s.Evidence, suffixes)
		e := AuditEntry{ID: s.ID, Name: s.Name, Evidence: s.Evidence, SHA256: rec.SHA256, Fetched: rec.Fetched, Error: rec.Error,
			Verified: []string{}, Unverified: rec.Missing}
		if e.Unverified == nil {
			e.Unverified = []string{}
		}
		for n := range rec.Found {
			e.Verified = append(e.Verified, n)
		}
		sort.Strings(e.Verified)
		for _, n := range e.Unverified {
			for labName, u := range labURL {
				if covers(n, labName) {
					if e.Lab == nil {
						e.Lab = map[string]string{}
					}
					e.Lab[labName] = u
				}
			}
		}
		r.Services++
		r.Suffixes += len(suffixes)
		r.VerifiedSuffixes += len(e.Verified)
		if len(e.Unverified) == 0 && e.Error == "" {
			r.FullyVerifiedServices++
		}
		if e.Error != "" {
			r.UnreachableEvidence++
		}
		r.Entries = append(r.Entries, e)
	}
	sort.Slice(r.Entries, func(i, j int) bool { return r.Entries[i].ID < r.Entries[j].ID })
	return r
}
