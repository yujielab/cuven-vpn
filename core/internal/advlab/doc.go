//go:build advlab

// Package advlab is the Adversary Lab (DESIGN15 WP0, ROADMAP16 decision 22): one harness for every traffic-analysis
// and fingerprint oracle. It is test and developer tooling only, behind the build tag advlab, and never linked into
// the Network Extension or the app.
//
//   - trace: the one trace schema (directions, wire sizes, relative times, packet classes; no addresses, names,
//     absolute times or payloads, by construction).
//   - emulate: the one impairment library (rate, queue, delay, jitter, loss, policers per flow/port/address,
//     QUIC-only throttles, blackouts, allow-list QoS) for Cuven Sim, the path simulator and the perf harness.
//   - classify: the in-house passive battery (CUMUL, burst and is-VPN flow features, an opening-sequence feature
//     set; logistic regression and boosted stumps with k-fold cross-validation and bootstrap AUC intervals).
//   - capture: recording connections for in-process tests and a pcap importer for owner-run lab captures, both
//     writing traces under DESIGN14 P0's capture policy.
//   - scorecard: named metrics with thresholds and margins, kept per commit; CI fails on a regression.
//
// Every figure it produces is our own classifier's, and is labelled 「我们自己的分类器，不代表审查系统」.
package advlab
