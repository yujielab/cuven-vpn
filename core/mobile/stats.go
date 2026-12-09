package mobile

import (
	"crypto/tls"
	"fmt"
	"math"
	"runtime/metrics"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Stats is a snapshot of one engine's counters for the app's traffic monitor. It
// carries no address, host name, key or flow detail. Values are cumulative for
// the engine's lifetime, never decrease while it runs, and stay readable after
// Stop.
type Stats struct {
	// Inner IP packets the device sent into the tunnel (accepted by the
	// packet policy and written to the transport without error) and received
	// from it (returned by ReadBatch after the inbound filter). Bytes are IP
	// packet lengths.
	PayloadBytesSent       int64
	PayloadBytesReceived   int64
	PayloadPacketsSent     int64
	PayloadPacketsReceived int64
	// Bytes the carrier sent and received on the network: QUIC packets
	// without UDP and IP headers for HY2 and the HTTPS/3 carrier. -1 when the
	// carrier cannot measure them (the plain UDP carrier, or a transport
	// without counters). 0 before Start.
	WireBytesSent     int64
	WireBytesReceived int64
	// The carrier's smoothed and minimum round-trip time in milliseconds,
	// or -1 when unknown, before the first sample, or when not running.
	SmoothedRTTMillis int64
	MinRTTMillis      int64
	// "https3", "tcp", "udp" or "hy2"; "" before Start or while the core
	// reconnects its carrier.
	Carrier string
	// The TLS key exchange group the carrier negotiated, for example
	// "X25519MLKEM768"; "" for the plain UDP carrier or when unknown.
	KeyExchange string
	// PostQuantumPSK: the Cuven Solomon session's WireGuard pre-shared key has been rotated with ML-KEM-768
	// (后量子前向安全, built in when the relay grants it). False on the static key: an old relay, a failed first
	// rotation in 标准 or 智能, raw UDP, Rome and Hysteria 2.
	PostQuantumPSK bool
	// Obfuscation and recovery counters, cumulative for the engine; 0 before
	// Start and -1 when the transport does not count them.
	PaddingBytesSent, PaddingBytesReceived int64 // Cuven WG envelope padding (bucket or neural); -1 for HY2
	CoverBytesSent, CoverBytesReceived     int64 // cover envelopes; HY2: keeper datagrams sent, 0 received
	CarrierReconnects                      int64
	PathMigrations                         int64
	CarrierFallbacks                       int64 // -1 for HY2
	// The throttle shadow (DESIGN12 U3(d), display only, memory only): TCP A/Bs the throttle rule started that found
	// TCP faster (agree) or not (differ), and of the former those where the candidate rule, which never acts, saw
	// the suspicion at least one window earlier. -1 when the transport has no throttle controller (HY2, raw UDP
	// without HTTPS/3), 0 before Start.
	ThrottleRuleAgree, ThrottleRuleDiffer int64
	ThrottleCandidateEarlier              int64
	// IdlePacketsSent is the outer envelopes (datagrams on HTTPS/3 and raw UDP; envelopes on the TCP carrier, which
	// share segments) sent while no inner packet crossed for 30 s, or while the system slept: what idleness costs on
	// the wire, keepalives and cover (DESIGN19 COST-5a, COST-A). -1 when the transport does not count them (HY2),
	// 0 before Start. Memory only.
	IdlePacketsSent int64
	// Wakes counts the Engine.Wake calls that ended a Sleep; WakeRedials the wake redials the core performed
	// (唤醒后立即重连: after a sleep longer than the carrier's idle timeout, with no carrier fresh since and a usable
	// path), so 对比测试's arms count both the same way (DESIGN19 REL-B). -1 when the transport does not take part
	// (HY2), 0 before Start. Memory only.
	Wakes, WakeRedials int64
	// IdleKeeperRamps counts the idle-keeper ramps begun (闲置时减少心跳, 实验性: the keepers' silences widen once
	// the tunnel is idle). -1 when the transport does not take part (HY2), 0 before Start or with the switch off.
	// Memory only.
	IdleKeeperRamps int64
	// 报文大小整形 (DESIGN12 U1, StartWireGuard shaping 1), for 诊断; all memory only and about this connection.
	// ShaperModel is "builtin" or "module" (whose tables the channel uses), "" when the shaper is off. There is no
	// fallback: a shaper that cannot load fails the connection. ChannelVersion is 「内置 v2 · 1721a449」 or
	// 「模块 v2 · …」 (the first 8 hex digits of the tables' SHA-256), "" when off. The counters are upstream envelope
	// choices that reached a table, were lengthened, or found the padding budget empty; -1 when off. Before Start, and after a start that
	// failed, every field here is 0 ("", false): key the display on ShaperModel != "".
	ShaperModel, ChannelVersion                         string
	ChannelDraws, ChannelLengthened, ChannelBudgetEmpty int64
	// The length-privacy meter (DESIGN12 U10, upstream envelopes): LengthEnvelopes counted (-1 when the shaper is
	// off), the remaining uncertainty of the 12-class true length in bits as an interval, with the channel (Wire) and
	// for default padding (Default), and padding bytes over unpadded bytes, sent and default. LengthShown is false
	// below 10,000 envelopes; the bit values are then not for display. Floats are -1 when the shaper is off.
	LengthEnvelopes                     int64
	LengthWireLow, LengthWireHigh       float64
	LengthDefaultLow, LengthDefaultHigh float64
	LengthPadding, LengthDefaultPadding float64
	LengthShown                         bool
	// 隧道拥塞控制 (DESIGN17 E7, HTTPS/3 only). TunnelCCUpload is the controller sending to the server now:
	// "newreno", "breaker" (断路器) or "bbr3". TunnelCCDownload is the one the server granted for its direction, or
	// "none" when it granted neither (show 「服务器未启用」 where one was chosen). Both are "" while HTTPS/3 does not
	// carry (TCP, raw UDP, HY2) or before it connected. TunnelCCAutoSwitches counts
	// 自动's decisions (choice changes, whether or not the carrier could apply one at once: 断路器 without the relay's
	// grant waits for the next connection) (-1 unless 自动 runs: chosen, started, not 高安全); TunnelCCFallbacks counts the controllers replaced by NewReno because
	// they broke an invariant, over this session's carrier connections (-1 when the tunnel does not report them, 0
	// before Start). The cc fields are read about once a second, never on the Stats call itself.
	TunnelCCUpload, TunnelCCDownload string
	TunnelCCAutoSwitches             int64
	TunnelCCFallbacks                int64
	// TunnelCCBBR3Unavailable: BBRv3 was chosen and NewReno uploads instead, since BBRv3 has not passed its gate.
	TunnelCCBBR3Unavailable bool
	// The HTTPS/3 carrier's envelopes sent as QUIC DATAGRAMs, as DATAGRAM capsules on the request stream, and dropped
	// for want of the relay's receive window (netpath.Counters); -1 when not counted. Counts only (诊断's HTTP/3 报文).
	DatagramsSent, CapsulesSent, CapsuleDrops int64
	// ServerIPLikelyBlocked: the relay's address froze repeatedly on this network (the IP-freeze rule: connections
	// cut after their first ~16–20 KB, on two carriers or three times in 10 minutes). Cleared by a sustained
	// connection to it, else after an hour. For 诊断 and the connection card (app).
	ServerIPLikelyBlocked bool
	// AutoCarrier and AutoReason are 智能's live carrier choice ("tcp", "quic", "profile"; "" when the engine is off)
	// and why ("policed UDP", "tcp-better verdict", "server IP likely blocked"; "" when nothing forced it). For 诊断
	// and 监控 (app).
	AutoCarrier, AutoReason string
	// Split envelope pieces sent and received (hs's option C, two pieces per split message; not in DatagramsSent), and
	// pairs the receiver gave up on; cumulative for the tunnel session, -1 when not counted. Counts only (诊断).
	SplitPiecesSent, SplitPiecesReceived, SplitIncomplete int64
	// 隧道丢包修复 (LOSSY-1, NEG fec; 实验性): repair envelopes and bytes sent, retransmissions, messages recovered,
	// repairs refused by the decoder's budget, and the current upload repair level (0: off); -1 when not counted.
	// Counts only (诊断).
	FECRepairsSent, FECRepairBytes, FECRetransmits, FECRecovered, FECOverBudget, FECLevel int64
	// TunnelCCRequested is the upload controller asked for, 自动 resolved ("newreno", "breaker", "bbr3"; "" as
	// TunnelCCUpload).
	TunnelCCRequested string

	// Cuven Rome (zero, "" and -1 on Solomon): RomeCarrier is the session's carrier, "q" (HTTP/3) or "t" (HTTP/2);
	// RomeEarly is set when this session logged in with 0-RTT; RomeResumed counts its re-attaches that resumed the
	// session, RomeFlowsResumed the flows that survived them and RomeFlowsLost those that did not (-1 when unknown).
	RomeCarrier      string
	RomeEarly        bool
	RomeResumed      int64
	RomeFlowsResumed int64
	RomeFlowsLost    int64
}

// Stats returns a snapshot of the engine's counters. It never returns nil
// (zeros, with RTT -1, before Start), never blocks on the network, and is safe
// to call concurrently with every other method, including Stop.
func (e *Engine) Stats() *Stats {
	quiet()
	stats := &Stats{
		PayloadBytesSent:       e.payload.bytesSent.Load(),
		PayloadBytesReceived:   e.payload.bytesReceived.Load(),
		PayloadPacketsSent:     e.payload.packetsSent.Load(),
		PayloadPacketsReceived: e.payload.packetsReceived.Load(),
	}
	e.mu.Lock()
	live, final := e.live, e.final
	e.mu.Unlock()

	var wire wireTotals
	if live != nil {
		wire = live.wireSnapshot()
	} else {
		wire = final
		wire.srttMillis, wire.minRTTMillis = -1, -1
	}
	stats.WireBytesSent, stats.WireBytesReceived = wire.sent, wire.received
	stats.SmoothedRTTMillis, stats.MinRTTMillis = wire.srttMillis, wire.minRTTMillis
	stats.Carrier, stats.KeyExchange = wire.carrier, wire.keyExchange
	if live != nil {
		if pq, ok := live.tunnel.(interface{ PostQuantumRotated() bool }); ok {
			stats.PostQuantumPSK = pq.PostQuantumRotated()
		}
	}
	c := wire.counters
	stats.PaddingBytesSent, stats.PaddingBytesReceived = c.PaddingBytesSent, c.PaddingBytesReceived
	stats.CoverBytesSent, stats.CoverBytesReceived = c.CoverBytesSent, c.CoverBytesReceived
	stats.CarrierReconnects, stats.PathMigrations, stats.CarrierFallbacks = c.CarrierReconnects, c.PathMigrations, c.CarrierFallbacks
	stats.DatagramsSent, stats.CapsulesSent, stats.CapsuleDrops = c.DatagramsSent, c.CapsulesSent, c.CapsuleDrops
	stats.SplitPiecesSent, stats.SplitPiecesReceived, stats.SplitIncomplete = c.SplitPiecesSent, c.SplitPiecesReceived, c.SplitIncomplete
	stats.FECRepairsSent, stats.FECRepairBytes, stats.FECRetransmits = c.FECRepairsSent, c.FECRepairBytes, c.FECRetransmits
	stats.FECRecovered, stats.FECOverBudget, stats.FECLevel = c.FECRecovered, c.FECOverBudget, c.FECLevel
	stats.ThrottleRuleAgree, stats.ThrottleRuleDiffer, stats.ThrottleCandidateEarlier = wire.shadowAgree, wire.shadowDiffer, wire.shadowEarlier
	stats.IdlePacketsSent = wire.idleSent
	stats.ServerIPLikelyBlocked = wire.ipBlocked
	stats.AutoCarrier, stats.AutoReason = e.smart.shown()
	stats.Wakes, stats.WakeRedials = wire.wakes, wire.wakeRedials
	stats.IdleKeeperRamps = wire.idleRamps
	wire.shaper.fill(stats)
	stats.TunnelCCUpload, stats.TunnelCCDownload, stats.TunnelCCFallbacks = wire.ccUpload, wire.ccDownload, wire.ccFallbacks
	stats.TunnelCCBBR3Unavailable = wire.ccBBR3Unavailable
	stats.TunnelCCRequested = wire.ccRequested
	e.fillRome(stats, wire.carrier)
	stats.TunnelCCAutoSwitches = -1
	if e.autoOn.Load() {
		stats.TunnelCCAutoSwitches = e.auto.switchCount()
	}
	return stats
}

// Memory is the Go runtime's share of the extension's memory, for 诊断 › 扩展资源 (ROADMAP16 §1.7: live Go
// heap ≤ 24 MiB). It belongs to the process, not to an engine, so it is read with ReadMemory and stays
// readable between connections. Numbers only.
type Memory struct {
	// GoHeapLive is the heap, in bytes, that the last garbage collection found live (runtime/metrics
	// /gc/heap/live:bytes): objects reachable at its mark phase, without the garbage allocated since. 0
	// before the first collection.
	GoHeapLive int64
	// GCCycles counts the garbage collections since the process started (/gc/cycles/total:gc-cycles).
	GCCycles int64
}

// liveHeapMetric is the runtime/metrics name behind Memory.GoHeapLive.
const liveHeapMetric = "/gc/heap/live:bytes"

// ReadMemory returns the Go runtime's memory figures. It never returns nil, never blocks on the network,
// does not stop the world (one runtime/metrics read of a value the collector keeps) and is safe to call
// from any thread, with or without an engine.
func ReadMemory() *Memory {
	quiet()
	sample := []metrics.Sample{{Name: liveHeapMetric}, {Name: "/gc/cycles/total:gc-cycles"}}
	metrics.Read(sample)
	memory := &Memory{}
	if sample[0].Value.Kind() == metrics.KindUint64 {
		memory.GoHeapLive = clamp(sample[0].Value.Uint64())
	}
	if sample[1].Value.Kind() == metrics.KindUint64 {
		memory.GCCycles = clamp(sample[1].Value.Uint64())
	}
	return memory
}

// Carrier names reported in Stats.Carrier.
const (
	carrierHY2    = "hy2"
	carrierHTTPS3 = "https3"
	carrierUDP    = "udp"
)

// wireStatsSource is implemented by transports that measure their carrier:
// *hy2.Client and *wg.Tunnel. In phase 2 the restructured transports keep it,
// cumulative across carrier swaps.
type wireStatsSource interface {
	// WireStats returns the carrier's bytes on the network and its RTT
	// estimates. ok is false when the carrier cannot measure them; the other
	// values are then zero. It reads atomics and never blocks.
	WireStats() (sent, received uint64, smoothedRTT, minRTT time.Duration, ok bool)
	// KeyExchange returns the negotiated TLS key exchange group, or 0.
	KeyExchange() tls.CurveID
}

// carrierReporter is implemented by transports whose carrier can change
// inside the core: *wg.Tunnel and *hy2.Session.
type carrierReporter interface{ Carrier() string }

// payloadCounters counts the inner IP packets that cross the engine. They live
// on the Engine, so they stay readable after Stop.
type payloadCounters struct {
	bytesSent, bytesReceived, packetsSent, packetsReceived atomic.Int64
}

// addSent adds one batch's forwarded packets.
func (c *payloadCounters) addSent(packets, bytes int64) {
	if packets == 0 {
		return
	}
	c.packetsSent.Add(packets)
	c.bytesSent.Add(bytes)
}

// addReceived adds one batch's delivered packets.
func (c *payloadCounters) addReceived(packets, bytes int64) {
	if packets == 0 {
		return
	}
	c.packetsReceived.Add(packets)
	c.bytesReceived.Add(bytes)
}

// wireTotals is what the engine knows about its carrier. The engine keeps the
// last one at Stop so Stats stays readable.
type wireTotals struct {
	sent, received           int64 // -1 unmeasurable
	srttMillis, minRTTMillis int64 // -1 unknown
	carrier, keyExchange     string
	counters                 netpath.Counters
	// The throttle shadow's tally; -1 without a throttle controller.
	shadowAgree, shadowDiffer, shadowEarlier int64
	// shadowSuspicions is the throttle rule's suspicion episodes, for the start prior (not in Stats).
	shadowSuspicions int64
	// shaper is the size shaper's reading; on is false when the shaper is off.
	shaper shaperReading
	// The tunnel's controllers ("" unknown) and fallbacks (-1 unknown), from ccReporter.
	ccUpload, ccDownload string
	ccFallbacks          int64
	ccBBR3Unavailable    bool
	ccRequested          string
	// idleSent is IdlePacketsSent (-1 unknown), from idleSource.
	idleSent int64
	// ipBlocked is the tunnel's IP-freeze mark (ServerIPLikelyBlocked).
	ipBlocked bool
	// wakes and wakeRedials are Wakes and WakeRedials (-1 unknown), from wakeSource.
	wakes, wakeRedials int64
	// idleRamps is IdleKeeperRamps (-1 unknown), from rampSource.
	idleRamps int64
}

// idleSource is implemented by *wg.Tunnel: envelopes sent while idle (DESIGN19 COST-5a).
type idleSource interface{ IdlePacketsSent() int64 }

// wakeSource is implemented by *wg.Tunnel: REL-B's wake counts.
type wakeSource interface{ WakeCounts() (wakes, redials int64) }

// rampSource is implemented by *wg.Tunnel: idle-keeper ramps begun.
type rampSource interface{ IdleRamps() int64 }

// shaperStatsSource is implemented by *shaping.Provable.
type shaperStatsSource interface{ Stats() shaping.ProvableStats }

// shaperReading is a size shaper's counters at one moment. The zero value (before Start) leaves the fields at 0.
type shaperReading struct {
	read, on bool
	stats    shaping.ProvableStats
}

// shaperOff is the reading of a session without a provable shaper.
var shaperOff = shaperReading{read: true}

// fill writes the reading into the Stats fields of 报文大小整形.
func (r shaperReading) fill(stats *Stats) {
	if !r.read {
		return
	}
	if !r.on {
		stats.ChannelDraws, stats.ChannelLengthened, stats.ChannelBudgetEmpty, stats.LengthEnvelopes = -1, -1, -1, -1
		stats.LengthWireLow, stats.LengthWireHigh, stats.LengthDefaultLow, stats.LengthDefaultHigh = -1, -1, -1, -1
		stats.LengthPadding, stats.LengthDefaultPadding = -1, -1
		return
	}
	s := r.stats
	stats.ShaperModel, stats.ChannelVersion = "builtin", fmt.Sprintf("内置 v2 · %x", s.Digest[:4])
	if s.Module {
		stats.ShaperModel, stats.ChannelVersion = "module", fmt.Sprintf("模块 v2 · %x", s.Digest[:4])
	}
	stats.ChannelDraws, stats.ChannelLengthened, stats.ChannelBudgetEmpty = clamp(s.Draws), clamp(s.Lengthened), clamp(s.BudgetEmpty)
	m := s.Meter
	stats.LengthEnvelopes = clamp(m.N)
	stats.LengthWireLow, stats.LengthWireHigh, stats.LengthDefaultLow, stats.LengthDefaultHigh = m.WireLow, m.WireHigh, m.DefaultLow, m.DefaultHigh
	stats.LengthPadding, stats.LengthDefaultPadding, stats.LengthShown = m.Padding, m.DefaultPadding, m.Shown
}

// shadowSource is implemented by *wg.Tunnel: the throttle shadow's tally.
type shadowSource interface{ ThrottleShadow() wg.ThrottleShadow }

// counterSource is implemented by transports that count obfuscation and
// recovery: *wg.Tunnel and *hy2.Session.
type counterSource interface{ Counters() netpath.Counters }

var uncounted = netpath.Counters{
	PaddingBytesSent: -1, PaddingBytesReceived: -1, CoverBytesSent: -1, CoverBytesReceived: -1,
	CarrierReconnects: -1, PathMigrations: -1, CarrierFallbacks: -1,
	DatagramsSent: -1, CapsulesSent: -1, CapsuleDrops: -1,
	SplitPiecesSent: -1, SplitPiecesReceived: -1, SplitIncomplete: -1,
	FECRepairsSent: -1, FECRepairBytes: -1, FECRetransmits: -1, FECRecovered: -1, FECOverBudget: -1, FECLevel: -1,
}

// wireSnapshot reads the session's carrier counters. It never blocks.
func (s *session) wireSnapshot() wireTotals {
	totals := wireTotals{
		sent: -1, received: -1, srttMillis: -1, minRTTMillis: -1,
		carrier: s.carrier, keyExchange: s.keyExchange, counters: uncounted,
		shadowAgree: -1, shadowDiffer: -1, shadowEarlier: -1,
	}
	totals.shaper = shaperOff
	totals.ccFallbacks = -1
	totals.idleSent = -1
	if source, ok := s.tunnel.(idleSource); ok {
		totals.idleSent = source.IdlePacketsSent()
	}
	if b, ok := s.tunnel.(interface{ ServerIPLikelyBlocked() bool }); ok {
		totals.ipBlocked = b.ServerIPLikelyBlocked()
	}
	totals.wakes, totals.wakeRedials = -1, -1
	if source, ok := s.tunnel.(wakeSource); ok {
		totals.wakes, totals.wakeRedials = source.WakeCounts()
	}
	totals.idleRamps = -1
	if source, ok := s.tunnel.(rampSource); ok {
		totals.idleRamps = source.IdleRamps()
	}
	if snap := s.cc.Load(); snap != nil {
		totals.ccUpload, totals.ccDownload, totals.ccFallbacks = snap.upload, snap.download, snap.fallbacks
		totals.ccBBR3Unavailable = snap.bbr3Unavailable
		totals.ccRequested = snap.requested
	}
	if s.shaper != nil {
		totals.shaper = shaperReading{read: true, on: true, stats: s.shaper.Stats()}
	}
	if source, ok := s.tunnel.(shadowSource); ok && s.carrier == carrierHTTPS3 {
		tally := source.ThrottleShadow()
		totals.shadowAgree, totals.shadowDiffer, totals.shadowEarlier = tally.Agree, tally.Differ, tally.CandidateEarlier
		totals.shadowSuspicions = tally.RuleSuspicions
	}
	if source, ok := s.transport.(counterSource); ok {
		totals.counters = source.Counters()
	} else if source, ok := s.tunnel.(counterSource); ok {
		totals.counters = source.Counters()
	}
	if reporter, ok := s.transport.(carrierReporter); ok {
		totals.carrier = reporter.Carrier()
	} else if reporter, ok := s.tunnel.(carrierReporter); ok {
		totals.carrier = reporter.Carrier()
	}
	if s.wire != nil {
		if sent, received, srtt, minRTT, ok := s.wire.WireStats(); ok {
			totals.sent, totals.received = clamp(sent), clamp(received)
			totals.srttMillis, totals.minRTTMillis = millis(srtt), millis(minRTT)
		}
	}
	return totals
}

// attachWireStats records the session's carrier name and its counters, from
// the transport or, failing that, the packet stack, in the same order as the
// liveness lookup. The TLS state is read once, after the handshake.
func (s *session) attachWireStats(carrier string) {
	s.carrier = carrier
	if source, ok := s.transport.(wireStatsSource); ok {
		s.wire = source
	} else if source, ok := s.tunnel.(wireStatsSource); ok {
		s.wire = source
	}
	if s.wire != nil {
		if curve := s.wire.KeyExchange(); curve != 0 {
			s.keyExchange = curve.String()
		}
	}
}

// millis converts an RTT estimate to whole milliseconds, or -1 when there is
// none. A sub-millisecond RTT reads 0.
func millis(d time.Duration) int64 {
	if d <= 0 {
		return -1
	}
	return d.Milliseconds()
}

// clamp converts a counter to int64, saturating at math.MaxInt64.
func clamp(u uint64) int64 {
	if u > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(u)
}
