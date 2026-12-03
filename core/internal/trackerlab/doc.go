// Package trackerlab is the Cuven Tracker Lab (DESIGN13 §3.2, D13-LAB): maintainer-only tools that build and check
// the tracker catalogue. It is compiled only with the build tag trackerlab and is never linked into the app or the
// tunnel extension (TestLabNeverLinked).
//
//   - catalog.go: the Lab's catalogue (data/catalog.json) and never-block list (data/never.json), their lint and the
//     export to core/shield/trackerdata's format.
//   - evidence.go: the evidence verifier. Every suffix cites a page of the vendor's own public documentation that
//     names it; the verifier fetches each page and records its SHA-256, date and a quote (data/evidence.lock.json).
//   - ct.go: Certificate Transparency mining of vendor zones into candidates for human review.
//   - recall.go: held-out-vendor recall of the catalogue on observed collection flows.
//
// Licences: public blocklists under GPL (HaGeZi, OISD, AdGuard DNS filter) are only ever compared privately, as
// counts; non-commercial lists are never used; nothing from either is committed (cmd/cuven-licenses ledger).
package trackerlab
