package cuventransport

import (
	"net/http"
	"sync/atomic"
)

// RelayCounters are the relay's operator counters (DESIGN19 PROBE-E): totals since the relay started, in memory only,
// with no addresses, keys or timestamps, for the operator A/B procedure that relay features use instead of the app's
// 对比测试 (docs/roadmap/handoff/edge.md, "Operator A/B"). Nothing reads them but the operator's own endpoint
// (cuven-wg-relay -operator-counters, loopback only); nothing is logged or written.
type RelayCounters struct {
	// DecoyRequests counts requests the decoy answered (every unauthenticated request, on every carrier port).
	DecoyRequests atomic.Uint64
	// CarrierSessions counts authorized carrier sessions started (HTTPS/3 and TCP). A TCP session starts once its
	// 200 is flushed: a stream the client cancels before then is neither a session nor refused.
	CarrierSessions atomic.Uint64
	// CarrierRefused counts authorized carrier requests the relay refused, on both carriers: 409 (a second stream
	// on the connection), 503 (relay busy, admission), a failed join or a codec error.
	CarrierRefused atomic.Uint64
	// CarrierRelayed counts sessions that passed at least one WireGuard frame each way, once per session: the
	// availability measure of the operator A/B (relayed / (relayed + refused)).
	CarrierRelayed atomic.Uint64
	// CarrierCapsuleDropped counts downstream DATAGRAM capsules the relay dropped because the client's stream
	// window had no room, or because the capsule would have left more than CapsuleBacklog unsent on the stream
	// (HTTPS/3 carrier; an envelope too large for a DATAGRAM goes as a capsule on the stream).
	CarrierCapsuleDropped atomic.Uint64
	// CarrierCapsulesSent counts downstream envelopes the relay sent as DATAGRAM capsules on the request stream
	// because they did not fit a QUIC DATAGRAM (HTTPS/3 carrier): the fallback whose drops CarrierCapsuleDropped
	// counts. Descriptive (the throughput lab's drop table).
	CarrierCapsulesSent atomic.Uint64
	// CarrierReliable counts sessions granted rc (R18 reliable carriage, reliable_carriage.go).
	CarrierReliable atomic.Uint64
	// CarrierSplitPiecesSent and CarrierSplitPiecesReceived count Split envelopes (DESIGN19 option C) the relay
	// queued downstream and received upstream; CarrierSplitIncomplete counts upstream pairs given up for a missing
	// half. Descriptive.
	CarrierSplitPiecesSent, CarrierSplitPiecesReceived, CarrierSplitIncomplete atomic.Uint64
	// CarrierSendqOverflow and CarrierSendqCoDel count downstream envelopes the relay's send queue dropped
	// (internal/sendq) because it was full and because CoDel dropped them, on both carriers. Descriptive.
	CarrierSendqOverflow, CarrierSendqCoDel atomic.Uint64
	// CarrierTCPStreams counts TCP connections the relay terminated (TCP-TERM, 标准模式, CONNECT streams spliced to
	// their destination); CarrierTCPRefused those refused (403 egress policy, 503 limits); CarrierTCPDialFailed those
	// whose destination refused or did not answer (502). Descriptive; no destination is kept.
	CarrierTCPStreams, CarrierTCPRefused, CarrierTCPDialFailed atomic.Uint64
	// CarrierTCPSessionPeak is the most TCP connections one session has had terminated at the same time since the
	// relay started (a page's burst of connections shows here: a value stuck at 15 would mean the listener's 16
	// streams were never raised). A high-water mark, not a count; no session or destination is kept.
	CarrierTCPSessionPeak atomic.Uint64
	// CarrierCCBBR1 counts sessions whose downlink controller was switched to BBRv1 because they were granted trm
	// (TCP-TERM's loss-tolerant controller, downlink_cc.go) or rc (高安全's download, reliable_carriage.go). Descriptive.
	CarrierCCBBR1 atomic.Uint64
	// CarrierCCBBR3 counts the same with BBRv3 (TrmBBR3: the gate passed or -bbr3-experimental). Descriptive.
	CarrierCCBBR3 atomic.Uint64
	// CCTrmLossTol counts the same with the loss-tolerant controller (TrmLossTolerant: -trm-cc losstol).
	// Descriptive.
	CCTrmLossTol atomic.Uint64
	// CarrierTooEarly counts early (0-RTT) carrier requests answered 425, which the client redoes in 1-RTT: a nonce
	// already admitted, or no room without eviction. Descriptive, not part of the A/B decision: whoever captured a
	// device's early flight can drive it, so it is kept out of CarrierRefused (R2).
	CarrierTooEarly atomic.Uint64
	// CarrierWindowBudgetFull counts HTTPS/3 connections (carrier sessions or speed test uploads) refused a receive
	// window growth past today's 512 KiB because the relay's window budget (carrierWindowBudget, hostmem.go) was
	// spent; once per connection.
	CarrierWindowBudgetFull atomic.Uint64
	// MirageValid, MirageMisses and MirageReplays count ClientHellos with a valid token, without one (or invalid),
	// and with a token already seen (PROBE-A), on every port Mirage examines (the TCP port in compat or strict, the
	// twin address).
	MirageValid, MirageMisses, MirageReplays atomic.Uint64
	// TwinSplices counts connections spliced to the origin on shape T's twin address; TwinRefused those closed
	// because the splice bounds were reached.
	TwinSplices, TwinRefused atomic.Uint64
	// MirageQUICSplices counts QUIC clients spliced to the origin's UDP port (PROBE-1, mirage_quic.go);
	// MirageQUICRefused those dropped because the splice bounds were reached.
	MirageQUICSplices, MirageQUICRefused atomic.Uint64
	// CarrierDownlinkBreaker and CarrierDownlinkBBR3 count HTTPS/3 sessions whose granted downlink controller (NEG
	// tcc, bb3) the relay installed; CarrierDownlinkWithdrawn those whose grant it withdrew because the switch failed
	// (the session keeps the relay-wide sender), so a withdrawn grant cannot hide in a lab's result.
	CarrierDownlinkBreaker, CarrierDownlinkBBR3, CarrierDownlinkWithdrawn atomic.Uint64
	// CarrierDownlinkBBR1 counts HTTPS/3 sessions granted bb1 whose switch to BBRv1 took (Solomon push).
	CarrierDownlinkBBR1 atomic.Uint64
	// UDPTermFlows counts UDP flows the relay opened for UDP-TERM (udp_term_egress.go); UDPTermRefused those the
	// egress policy refused; UDPTermFlowLimited those refused by a cap (a session's open flows, its rate of new
	// flows, or the relay's open flows); UDPTermDialFailed those with no socket. UDPTermDroppedUp and
	// UDPTermDroppedDown count datagrams dropped toward the destination and toward the client (a rate cap, the
	// unanswered or reply-ratio guard, an oversize reply, a closed flow); UDPTermIdleReaped counts flows closed for
	// idleness. Descriptive; no destination is kept.
	UDPTermFlows, UDPTermRefused, UDPTermFlowLimited, UDPTermDialFailed atomic.Uint64
	UDPTermDroppedUp, UDPTermDroppedDown, UDPTermIdleReaped             atomic.Uint64
}

// Snapshot returns the counters by name, for the operator endpoint.
func (c *RelayCounters) Snapshot() map[string]uint64 {
	return map[string]uint64{
		"decoy_requests":                c.DecoyRequests.Load(),
		"carrier_sessions":              c.CarrierSessions.Load(),
		"carrier_refused":               c.CarrierRefused.Load(),
		"carrier_relayed":               c.CarrierRelayed.Load(),
		"carrier_capsule_dropped":       c.CarrierCapsuleDropped.Load(),
		"carrier_capsules_sent":         c.CarrierCapsulesSent.Load(),
		"carrier_split_pieces_sent":     c.CarrierSplitPiecesSent.Load(),
		"carrier_split_pieces_received": c.CarrierSplitPiecesReceived.Load(),
		"carrier_split_incomplete":      c.CarrierSplitIncomplete.Load(),
		"carrier_sendq_overflow":        c.CarrierSendqOverflow.Load(),
		"carrier_sendq_codel":           c.CarrierSendqCoDel.Load(),
		"carrier_tcp_streams":           c.CarrierTCPStreams.Load(),
		"carrier_tcp_refused":           c.CarrierTCPRefused.Load(),
		"carrier_tcp_session_peak":      c.CarrierTCPSessionPeak.Load(),
		"carrier_tcp_dial_failed":       c.CarrierTCPDialFailed.Load(),
		"carrier_cc_bbr1":               c.CarrierCCBBR1.Load(),
		"carrier_cc_bbr3":               c.CarrierCCBBR3.Load(),
		"cc_trm_losstol":                c.CCTrmLossTol.Load(),
		"carrier_window_budget_full":    c.CarrierWindowBudgetFull.Load(),
		"carrier_too_early":             c.CarrierTooEarly.Load(),
		"mirage_valid":                  c.MirageValid.Load(),
		"mirage_misses":                 c.MirageMisses.Load(),
		"mirage_replays":                c.MirageReplays.Load(),
		"twin_splices":                  c.TwinSplices.Load(),
		"twin_refused":                  c.TwinRefused.Load(),
		"mirage_quic_splices":           c.MirageQUICSplices.Load(),
		"mirage_quic_refused":           c.MirageQUICRefused.Load(),
		"carrier_downlink_breaker":      c.CarrierDownlinkBreaker.Load(),
		"carrier_downlink_bbr3":         c.CarrierDownlinkBBR3.Load(),
		"carrier_downlink_bbr1":         c.CarrierDownlinkBBR1.Load(),
		"carrier_downlink_withdrawn":    c.CarrierDownlinkWithdrawn.Load(),
		"udp_term_flows":                c.UDPTermFlows.Load(),
		"udp_term_refused":              c.UDPTermRefused.Load(),
		"udp_term_flow_limited":         c.UDPTermFlowLimited.Load(),
		"udp_term_dial_failed":          c.UDPTermDialFailed.Load(),
		"udp_term_dropped_up":           c.UDPTermDroppedUp.Load(),
		"udp_term_dropped_down":         c.UDPTermDroppedDown.Load(),
		"udp_term_idle_reaped":          c.UDPTermIdleReaped.Load(),
		// LOSSY-1 (fec_session.go), process-wide like FlowDupCopies: the operator A/B of -fec.
		"fec_repairs_sent":     FECRelayCounters.RepairsSent.Load(),
		"fec_repair_bytes":     FECRelayCounters.RepairBytes.Load(),
		"fec_retransmits":      FECRelayCounters.Retransmits.Load(),
		"fec_recovered":        FECRelayCounters.Recovered.Load(),
		"fec_over_budget":      FECRelayCounters.OverBudget.Load(),
		"fec_nack_out_of_ring": FECRelayCounters.NackOutOfRing.Load(),
		"fec_local_drops":      FECRelayCounters.LocalDrops.Load(),
		"fec_capped":           FECRelayCounters.Capped.Load(),
	}
}

// add increments a counter of c when c is set.
// addN adds n to field; c may be nil.
func (c *RelayCounters) addN(field func(*RelayCounters) *atomic.Uint64, n uint64) {
	if c != nil && n > 0 {
		field(c).Add(n)
	}
}

// raise lifts a high-water mark to n.
func (c *RelayCounters) raise(field func(*RelayCounters) *atomic.Uint64, n uint64) {
	if c == nil {
		return
	}
	for f := field(c); ; {
		old := f.Load()
		if n <= old || f.CompareAndSwap(old, n) {
			return
		}
	}
}

func (c *RelayCounters) add(field func(*RelayCounters) *atomic.Uint64) {
	if c != nil {
		field(c).Add(1)
	}
}

// refused counts an authorized carrier request the relay refused.
func (c *RelayCounters) refused() {
	c.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierRefused })
}

// tooEarly counts an early carrier request answered 425.
func (c *RelayCounters) tooEarly() {
	c.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierTooEarly })
}

// relayedOnce counts one session in CarrierRelayed the first time it has passed a WireGuard frame each way.
type relayedOnce struct {
	counters       *RelayCounters
	up, down, done atomic.Bool
}

// upstream marks a frame passed to WireGuard; downstream one passed to the client.
func (r *relayedOnce) upstream()   { r.mark(&r.up, &r.down) }
func (r *relayedOnce) downstream() { r.mark(&r.down, &r.up) }

func (r *relayedOnce) mark(this, other *atomic.Bool) {
	if r.counters == nil || this.Load() {
		return
	}
	this.Store(true)
	if other.Load() && r.done.CompareAndSwap(false, true) {
		r.counters.CarrierRelayed.Add(1)
	}
}

// countDecoy wraps the decoy handler to count its requests.
func countDecoy(h http.Handler, c *RelayCounters) http.Handler {
	if c == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.DecoyRequests.Add(1)
		h.ServeHTTP(w, r)
	})
}
