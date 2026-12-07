package resolver

import (
	"sync/atomic"
	"time"
)

// counters are the resolver's session counts: integers only, never a name or an address (DESIGN13 §3.6).
type counters struct {
	udp, queries, local, blocked, answered, failed, malformed, busy, dropped atomic.Uint64
	upstreamFailures, fallback, truncated, optPassed, queueFull, faults      atomic.Uint64
	tcpConns, tcpRefused, tcpQueries, probes, rebind, adopted                atomic.Uint64
	cacheHits, staleServed, prefetches, coalesced, raceWins, siblings        atomic.Uint64
	coldPlain                                                                atomic.Uint64
	latency                                                                  histogram
}

// Stats is a snapshot of the resolver's counts.
type Stats struct {
	// Queries counts DNS queries taken (UDP and TCP); UDP counts UDP packets taken.
	Queries, UDP uint64
	// Local counts answers made on the device (blocked, local names, errors); Blocked the filter's blocks.
	Local, Blocked uint64
	// Answered counts upstream answers delivered; Failed queries the upstream and fallback could not answer.
	Answered, Failed uint64
	// Malformed, Busy (in-flight limit reached) and Dropped (not a DNS query, or in the fault state) count packets
	// taken without an answer.
	Malformed, Busy, Dropped uint64
	// UpstreamFailures counts failed upstream exchanges; Fallback those retried on the plain fallback.
	UpstreamFailures, Fallback uint64
	// Truncated counts answers cut to TC=1 for the client's limit; OPTPassed answers whose OPT record could not be
	// rebuilt (not the last record) and passed as sent.
	Truncated, OPTPassed uint64
	// QueueFull counts answers dropped because the device queue was full.
	QueueFull uint64
	// Faults counts panics; Faulted is the fault state.
	Faults  uint64
	Faulted bool
	// TCPConns counts accepted DNS-over-TCP connections, TCPRefused refused ones, TCPQueries their queries.
	TCPConns, TCPRefused, TCPQueries uint64
	// Probes counts authenticated DNS path probes answered (C6).
	Probes uint64
	// Adopted counts uploads taken over by C10 (接收即丢弃).
	Adopted uint64
	// Rebind counts public names answered with private addresses only (局域网重绑定防护), blocked or not.
	Rebind uint64
	// LatencyP50Ms and LatencyP95Ms are the upstream's answer times this session, in milliseconds (bucket upper
	// bounds; -1 before the first answer).
	LatencyP50Ms, LatencyP95Ms int64
	// CacheHits counts queries answered from the answer cache (StaleServed of them, or after an upstream failure,
	// with an expired answer); Prefetches background refreshes started.
	CacheHits, StaleServed, Prefetches uint64
	// Coalesced counts queries answered with an identical query's upstream answer (no query of their own).
	Coalesced uint64
	// RaceWins counts races won by an upstream other than the one in use; Siblings A/AAAA fetches of the other
	// family started for a missed question.
	RaceWins, Siblings uint64
	// ColdPlain counts client queries also sent to the plain fallback because no encrypted connection was warm.
	ColdPlain uint64
}

// Stats returns the resolver's counts.
func (r *Resolver) Stats() Stats {
	s := &r.stats
	return Stats{
		Queries: s.queries.Load(), UDP: s.udp.Load(), Local: s.local.Load(), Blocked: s.blocked.Load(),
		Answered: s.answered.Load(), Failed: s.failed.Load(), Malformed: s.malformed.Load(), Busy: s.busy.Load(),
		Dropped: s.dropped.Load(), UpstreamFailures: s.upstreamFailures.Load(), Fallback: s.fallback.Load(),
		Truncated: s.truncated.Load(), OPTPassed: s.optPassed.Load(), QueueFull: s.queueFull.Load(),
		Faults: s.faults.Load(), Faulted: r.faulted.Load(),
		TCPConns: s.tcpConns.Load(), TCPRefused: s.tcpRefused.Load(), TCPQueries: s.tcpQueries.Load(), Probes: s.probes.Load(), Rebind: s.rebind.Load(), Adopted: s.adopted.Load(),
		LatencyP50Ms: s.latency.quantile(0.50), LatencyP95Ms: s.latency.quantile(0.95),
		CacheHits: s.cacheHits.Load(), StaleServed: s.staleServed.Load(), Prefetches: s.prefetches.Load(), Coalesced: s.coalesced.Load(), RaceWins: s.raceWins.Load(), Siblings: s.siblings.Load(), ColdPlain: s.coldPlain.Load(),
	}
}

// histogram counts durations in fixed millisecond buckets: lock-free, constant memory.
type histogram struct {
	buckets [len(bucketBounds) + 1]atomic.Uint64
}

// bucketBounds are the buckets' upper bounds in milliseconds.
var bucketBounds = [...]int64{1, 2, 5, 10, 15, 20, 30, 40, 50, 75, 100, 150, 200, 300, 400, 500, 750, 1000, 1500, 2000, 4000}

func (h *histogram) observe(d time.Duration) {
	ms := d.Milliseconds()
	for i, b := range bucketBounds {
		if ms <= b {
			h.buckets[i].Add(1)
			return
		}
	}
	h.buckets[len(bucketBounds)].Add(1)
}

// quantile returns the upper bound of the bucket holding quantile q, or -1 when empty; the overflow bucket reports
// twice the last bound.
func (h *histogram) quantile(q float64) int64 {
	var counts [len(bucketBounds) + 1]uint64
	var total uint64
	for i := range counts {
		counts[i] = h.buckets[i].Load()
		total += counts[i]
	}
	if total == 0 {
		return -1
	}
	rank := uint64(q*float64(total-1)) + 1
	var seen uint64
	for i, c := range counts {
		seen += c
		if seen >= rank {
			if i == len(bucketBounds) {
				return 2 * bucketBounds[len(bucketBounds)-1]
			}
			return bucketBounds[i]
		}
	}
	return 2 * bucketBounds[len(bucketBounds)-1]
}
