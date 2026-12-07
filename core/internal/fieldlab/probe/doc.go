//go:build fieldlab && advlab

// Package probe is DESIGN19 PROBE-6's blocking lab: a censor that sits in the field lab's path (the bridge of
// fieldlab/speed, as a packet filter) and blocks the way published censors do, so each relay shape and each rival
// can be measured on whether it survives being probed and then blocked.
//
// Build tags fieldlab and advlab: lab only, never linked into the app or the relay.
//
// # The censor
//
// Censor.Packet judges every packet the bridge moves (up: client → server). It keeps a bounded flow table, reads
// each flow's first client flight (classify.go: a TLS ClientHello with its SNI and ALPN, a plain HTTP request, a QUIC
// v1 Initial decrypted with the public Initial keys, or anything else), and applies the Rules:
//
//   - an SNI allow list, optionally with a name-to-address check;
//   - a protocol whitelist (TLS, HTTP and QUIC only);
//   - a per-flow byte budget on what the server sends;
//   - a QUIC Initial block, by SNI or for every Initial;
//   - Wu et al.'s fully-encrypted-traffic rule with its residual block;
//   - probe-then-block: the server endpoint of a flow is probed (ConformanceProber: replays, a byte-changed replay,
//     random bytes and protocol checks; or ReferenceProber, an upper bound that diffs advlab's probe suite against a
//     reference server) and, if judged a proxy, blocked for every client.
//
// rules.go names each rule's published basis (Basis* constants) and builds the profiles the cells run (GFW,
// Whitelister, AllowList, ByteBudget, QUICInitialBlock). Every figure that no cited measurement gives is a lab
// parameter, and the profile's Basis says so.
//
// # Limits, stated in every report
//
//   - The censor reads TCP bytes in order only (no reassembly of reordered segments) and the first QUIC datagram
//     only; it does not reassemble IP fragments. A ClientHello split across QUIC datagrams is not read (Solomon's
//     spans 3 Initials, its post-quantum key share), as Zohaib et al. found of the GFW; GFWReassembling
//     (Rules.QUICReassemble) is the labelled upper bound that reads it across the first 4 (keeping only the
//     decrypted CRYPTO data, at most 16 KiB per flow, for at most 1024 flows at once).
//   - Its prober probes from the lab's client side, exempted by the filter; a real censor probes from many
//     addresses.
//   - The censor's state is bounded (65536 flows, 4096 events) and in memory only. A blocked flow pushed out of the
//     flow table by newer flows stays blocked while it is used (16384 such flows, each forgotten after 10 minutes
//     of silence); past 16384 at once, the excess is forgotten and passes as a flow whose start was missed.
package probe
