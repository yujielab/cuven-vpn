// Package privacy measures the privacy and fail-closed rows of DESIGN18 §2.3 for every competitor configuration
// (core/internal/fieldlab/configs) on the Linux lab: what each server and client writes to its output and to disk at
// its default and most verbose levels, and what its traffic shows a passive observer (the TLS or QUIC ClientHello,
// post-quantum key shares, bytes that repeat across sessions, keepalive timing). Rows that can only be read, not run,
// are marked 「依据文档」. Captures stay on the lab machine; only derived figures are written out.
package privacy
