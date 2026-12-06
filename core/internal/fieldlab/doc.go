//go:build fieldlab && advlab

// Package fieldlab is DESIGN18's field lab: Solomon against the field,
// measured in session containers, unprivileged, with no CI job.
//
// Build tags: fieldlab and advlab (it reuses advlab/emulate). Run:
//
//	cd core && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-fieldlab run -cell bulk -n 10 -out DIR
//
// # What is here (the API other tracks plug cells into)
//
//   - versions.txt, Artifacts, Lookup, Fetch: each competitor release pinned
//     by version and SHA-256; Fetch downloads into CacheDir (outside the
//     repository) and refuses a mismatch. Fetch never runs a file.
//   - Path, UDPProxy: an unprivileged UDP proxy on loopback that applies one
//     advlab/emulate link per direction (rate, delay, jitter, loss,
//     Gilbert-Elliott, policers, UDP/QUIC blocks, blackouts). Point a row's
//     client at Addr and the proxy at its server.
//   - Stack, ServeWireGuard, BareWireGuardClient, SolomonClient: the
//     WireGuard-based rows, with gVisor inner stacks so no TUN, root or
//     namespace is needed. ServeBulk and Download: the bulk service every
//     row's server carries and the measured download.
//   - Summarize, Row, Cell, Scorecard, Lead, Verdict: n runs per row, a
//     Student-t 95 % interval, "lead" only when intervals do not overlap and
//     n >= MinRuns; JSON and Markdown output, every figure labelled Label
//     with the commit, the versions and the machine.
//
// A new cell is a function that, for each row, starts the row's server and
// client as separate processes (cmd/cuven-fieldlab's serve/client helpers, or
// a competitor's pinned binary), puts a UDPProxy between them, measures one
// value per run, and returns a Cell. Competitors are configured as their own
// documentation recommends, quoted in Row.Config.
//
// # Limits (stated in every report)
//
//   - Inner TCP of the WireGuard-based rows is gVisor's (CUBIC, SACK) at both
//     ends; proxy protocols carry their streams on the host kernel's TCP.
//   - Without root, packet loss can be imposed only on UDP; TCP-based rows
//     can be rate- and delay-shaped but not lossy.
//   - Nothing leaves the container: every socket is on 127.0.0.1; Fetch only
//     downloads pinned GitHub release files.
package fieldlab
