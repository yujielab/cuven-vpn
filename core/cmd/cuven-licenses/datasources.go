package main

// The data-source ledger (DESIGN12 N4, DESIGN13 §3.2 and §10.2): every data file in the repository that is not code
// has one row here naming where its content comes from, under which licence, and whether the app ships it. A test
// walks the data directories and fails on a file without a row (or with two), and on a shipped row under a licence
// the project may not ship (GPL, AGPL, LGPL, share-alike or non-commercial). A row may name files that are not in
// this branch yet (other tracks' data); that is not checked. The licence page's
// data notices are generated from the shipped rows that need attribution.
//
// Third-party lists the project may use only privately (HaGeZi, OISD, AdGuard DNS filter: GPL-3.0) or never
// (Disconnect, DuckDuckGo Tracker Radar, Ghostery: non-commercial; Peter Lowe: no licence) have rows of their own
// with no files: they document that nothing derived from them is committed.

import (
	"path"
	"strings"
)

// Use says what the project does with a source.
type Use string

const (
	// UseShipped: the content, or data derived from it, is compiled into the app.
	UseShipped Use = "shipped"
	// UseTraining: used only to train or evaluate in maintainer tools; the shipped artifact holds no copy of it.
	UseTraining Use = "training"
	// UsePrivate: evaluated on the maintainer's computer only; never committed, never shipped. Counts only.
	UsePrivate Use = "private"
	// UseNever: never used at all.
	UseNever Use = "never"
)

// dataSource is one row of the ledger.
type dataSource struct {
	ID      string
	Name    string
	License string // SPDX id, or LicenseRef-Cuven for the project's own data
	URL     string
	Use     Use
	// Files are repository paths (path.Match patterns, relative to the repository root) holding this source's
	// content or data derived from it.
	Files []string
	// Version is what the licence page shows as the version (a snapshot date).
	Version string
	// Notice is the attribution text the licence page shows; empty when the licence needs none.
	Notice string
	// Pending marks shipped data that is committed but not yet compiled into the app: its notice joins the licence
	// page in the release whose code first loads it.
	Pending bool
}

// ownLicense is the SPDX reference of data the project writes itself.
const ownLicense = "LicenseRef-Cuven"

// shippable lists the licences under which data may be compiled into the app: permissive, attribution at most.
var shippable = map[string]bool{
	ownLicense: true, "CC0-1.0": true, "CC-BY-3.0": true, "CC-BY-4.0": true, "MIT": true, "Unicode-3.0": true,
	"MPL-2.0": true, "BSD-3-Clause": true, "Apache-2.0": true,
}

// forbiddenToCommit are licence words that may never appear on a row with files: copyleft or non-commercial data.
var forbiddenToCommit = []string{"GPL", "-SA", "-NC", "NoAssertion", "NONE"}

// dataDirs are the directories (relative to the repository root) whose every file needs a ledger row.
var dataDirs = []string{
	"core/exempt/clean/data",
	"core/exempt/clean/data/uts39",
	"core/exempt/clean/dga",
	"core/exempt/names/data",
	"core/shaping/model",
	"core/shield/trackerdata/data",
	"core/internal/trackerlab/data",
}

var dataSources = []dataSource{
	{
		ID: "majestic.com/majestic-million", Name: "Majestic Million", License: "CC-BY-3.0",
		URL: "https://majestic.com/reports/majestic-million", Use: UseShipped, Version: "2026-11",
		Files: []string{"core/exempt/clean/data/wellknown.txt", "core/exempt/clean/dga/model.bin"},
		Notice: "Cuven Solomon's well-known domain list and the training data of its random-name model are derived from " +
			"the Majestic Million (https://majestic.com/reports/majestic-million) by Majestic-12 Ltd, licensed under " +
			"Creative Commons Attribution 3.0 (https://creativecommons.org/licenses/by/3.0/). The list was reduced to " +
			"the top registrable domains.\n",
	},
	{
		ID: "unicode.org/uts39-confusables", Name: "Unicode confusables (UTS #39)", License: "Unicode-3.0",
		URL: "https://www.unicode.org/Public/security/latest/confusables.txt", Use: UseShipped, Pending: true,
		Files: []string{"core/exempt/clean/data/uts39/*"},
		Notice: "The look-alike checks use data derived from confusables.txt of Unicode Technical Standard #39, " +
			"Copyright © 1991-2026 Unicode, Inc., distributed under the Unicode License v3 " +
			"(https://www.unicode.org/license.txt).\n",
	},
	{
		ID: "project/exempt-lists", Name: "Cuven 例外网络 lists", License: ownLicense, Use: UseShipped,
		Files: []string{
			"core/exempt/clean/data/confusables.txt", "core/exempt/clean/data/dynamic.txt",
			"core/exempt/clean/data/system.txt", "core/exempt/clean/data/trackers.txt",
			"core/exempt/clean/data/brandowned.txt", "core/exempt/clean/data/trackertokens.txt",
			"core/exempt/clean/data/trackerhosts.txt",
			"core/exempt/names/data/*",
		},
	},
	{
		ID: "project/shaper-model", Name: "Cuven shaper model", License: ownLicense, Use: UseShipped,
		Files: []string{"core/shaping/model/*"},
	},
	{
		// Reserved in core/REGISTRY.md §6; DESIGN13 §10.2 (1). The catalogue is compiled by the project from vendor
		// documentation and the Tracker Lab's own measurements.
		ID: "cuven/tracker-core", Name: "Cuven 追踪器名单", License: ownLicense, Use: UseShipped,
		// The Lab's source catalogue, never-block list and evidence lock: names and vendor URLs (facts) with short
		// quotes as citations; core/shield/trackerdata is exported from them.
		Files: []string{"core/shield/trackerdata/data/*", "core/internal/trackerlab/data/*"},
	},
	{
		ID: "adguard/cname-trackers", Name: "AdGuard cname-trackers", License: "MIT",
		URL: "https://github.com/AdguardTeam/cname-trackers", Use: UseTraining,
	},
	{
		ID: "adaway/hosts", Name: "AdAway default hosts", License: "CC-BY-3.0",
		URL: "https://adaway.org/hosts.txt", Use: UseTraining,
	},
	{ID: "hagezi/dns-blocklists", Name: "HaGeZi DNS blocklists", License: "GPL-3.0-only", URL: "https://github.com/hagezi/dns-blocklists", Use: UsePrivate},
	{ID: "oisd.nl", Name: "OISD", License: "GPL-3.0-only", URL: "https://oisd.nl", Use: UsePrivate},
	{ID: "adguard/dns-filter", Name: "AdGuard DNS filter", License: "GPL-3.0-only", URL: "https://github.com/AdguardTeam/AdGuardSDNSFilter", Use: UsePrivate},
	{ID: "disconnect/services", Name: "Disconnect tracking protection", License: "CC-BY-NC-SA-4.0", Use: UseNever},
	{ID: "duckduckgo/tracker-radar", Name: "DuckDuckGo Tracker Radar", License: "CC-BY-NC-SA-4.0", Use: UseNever},
	{ID: "ghostery/trackerdb", Name: "Ghostery TrackerDB", License: "CC-BY-NC-SA-4.0", Use: UseNever},
	{ID: "pgl.yoyo.org", Name: "Peter Lowe's list", License: "NONE", Use: UseNever},
}

// ledgerProblems checks the ledger against the files present (repository-relative paths in the data
// directories). It returns one line per problem.
func ledgerProblems(present []string) []string {
	var problems []string
	ids := map[string]bool{}
	for _, s := range dataSources {
		if ids[s.ID] {
			problems = append(problems, "duplicate row "+s.ID)
		}
		ids[s.ID] = true
		switch s.Use {
		case UseShipped:
			if !shippable[s.License] {
				problems = append(problems, s.ID+": licence "+s.License+" may not be shipped")
			}
			if s.License != ownLicense && s.License != "CC0-1.0" && s.Notice == "" {
				problems = append(problems, s.ID+": a shipped third-party source needs a notice")
			}
		case UseTraining:
			if !shippable[s.License] {
				problems = append(problems, s.ID+": training input under "+s.License)
			}
			if len(s.Files) > 0 {
				problems = append(problems, s.ID+": training input has committed files")
			}
		case UsePrivate, UseNever:
			if len(s.Files) > 0 {
				problems = append(problems, s.ID+": "+string(s.Use)+" source has committed files")
			}
		default:
			problems = append(problems, s.ID+": unknown use")
		}
		if len(s.Files) > 0 {
			for _, word := range forbiddenToCommit {
				if strings.Contains(strings.ToUpper(s.License), strings.ToUpper(word)) {
					problems = append(problems, s.ID+": committed files under "+s.License)
				}
			}
		}
	}
	for _, file := range present {
		owners := 0
		for _, s := range dataSources {
			for _, pattern := range s.Files {
				if ok, _ := path.Match(pattern, file); ok {
					owners++
					break
				}
			}
		}
		switch owners {
		case 0:
			problems = append(problems, file+": no ledger row")
		case 1:
		default:
			problems = append(problems, file+": more than one ledger row")
		}
	}
	return problems
}

// dataSourceNotices returns the licence page entries of the shipped third-party data.
func dataSourceNotices() []component {
	var out []component
	for _, s := range dataSources {
		if s.Use != UseShipped || s.Notice == "" || s.Pending {
			continue
		}
		out = append(out, component{Module: s.ID, Name: s.Name, Version: s.Version, License: s.License,
			Files: []licenseFile{{Name: "NOTICE", Text: s.Notice}}})
	}
	return out
}
