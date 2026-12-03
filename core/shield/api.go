// Package shield is the privacy shield of the tunnel extension (DESIGN13): the tracker gates on the first bytes of
// every connection, the in-core resolver and the privacy report. This file is its contract with the rest of the core,
// landed before any implementation (ROADMAP16 W0, D13-SEAM); D13-GATE stewards it from W3.
//
// What every implementation keeps (DESIGN13 §2.2, each with a test):
//
//   - I1 remove-only. The shield can drop a device packet or hand the device one. It never opens a socket, reads a
//     file or sends anything outside the tunnel: TestShieldImports allows the standard library without the packages
//     that dial, listen, execute or read files, plus golang.org/x/net/dns/dnsmessage, core/internal/{tlshello,
//     quicinitial,namefeat} and core/tinynn. The resolver reaches its upstream only through an interface wired in
//     core/mobile.
//   - I2 doubt passes. A packet the shield cannot parse, or that is out of order, oversized or over a bound, is
//     forwarded and counted as unchecked. A panic on a slow path moves the shield to a reported fault, never to silence.
//   - I7 the resolver fails closed. Doubt never passes for packets to the resolver's addresses: the engine's packet
//     policy drops them after Intercept in every mode, so a fault or a missing shield cannot send a query past the
//     relay.
//   - I8 session memory. Names exist only in fixed slots zeroed after the verdict; what outlives a verdict is a keyed
//     hash under a per-session key, in age-bounded sets. Nothing is persisted. Everything below that leaves the shield
//     is an integer.
package shield

// Verdict is the shield's decision on one packet.
type Verdict uint8

const (
	// Forward: the packet continues on its path, possibly rewritten in place.
	Forward Verdict = iota
	// Drop: the packet goes no further. Whatever the device should see instead (a reset, an ICMP error, a DNS
	// answer) the shield queues toward the device itself.
	Drop
)

// Hooks is the shield as core/mobile's packet engine calls it. The engine calls the hooks in the fixed order of
// ROADMAP16 decision 7:
//
//	device → tunnel:  Intercept → packet policy (drops the resolver's addresses) → Outbound → connection tracking →
//	                  flow detector → ACK thinning → tunnel
//	tunnel → device:  inbound filter → Divert → flow detector → Inbound → exemption rewrite → device
//
// Packets of the core's own client stack (the resolver's upstream connections) enter the tunnel without Intercept and
// Outbound: the policy and connection tracking apply to them, the gates do not.
//
// A packet is valid only during the call: the engine reuses its buffer, so a hook copies whatever it keeps. Hooks are
// called concurrently from the engine's reader and writer, must not block, and must not allocate for a packet they
// forward unchanged (fast path ≤ 100 ns, DESIGN13 §7.1). An engine without a shield passes every packet.
type Hooks interface {
	// Intercept takes a device packet addressed to the resolver out of the path, before the packet policy, and
	// reports whether it did. The shield answers it toward the device.
	Intercept(packet []byte) bool
	// Outbound judges a device packet the policy allowed: the TLS, QUIC and HTTP/1 gates and the in-place DNS layer.
	Outbound(packet []byte) Verdict
	// Divert takes an inbound packet that belongs to the core's own client stack, matched by its exact 4-tuple, and
	// reports whether it did. Such packets never reach the device.
	Divert(packet []byte) bool
	// Inbound judges an inbound packet admitted for the device, after the flow detector: CNAME checks on DNS answers
	// that still pass through the tunnel. It may rewrite the packet in place.
	Inbound(packet []byte) Verdict
}

// Proto is the protocol whose first bytes named a flow.
type Proto uint8

const (
	ProtoTLS Proto = 1 + iota
	ProtoQUIC
	ProtoHTTP1
)

// Decision is what a gate decided for a flow.
type Decision uint8

const (
	// Passed: the name is not listed.
	Passed Decision = 1 + iota
	// Blocked: the name is listed; the completing segment or datagram was dropped and the flow reset.
	Blocked
	// Allowed: the name is listed but passed (the never-block floor, this session's own hosts, a pause or 放行).
	Allowed
	// Unchecked: no name could be read; the flow passed (I2).
	Unchecked
	// Observed: the name is listed with documented evidence only (not verified by the Tracker Lab): counted as
	// 「疑似追踪（未核实）」, never blocked.
	Observed
)

// End says how a flow ended.
type End uint8

const (
	EndFin     End = 1 + iota // both directions closed
	EndReset                  // a reset in either direction
	EndAged                   // idle past the sketch's age
	EndSession                // the session closed with the flow open
)

// MaxNameFeatures bounds FlowVerdict.Features: the hashed features of the name a verdict read (DESIGN13 C7(a): ≤ 64),
// computed at the verdict by the net-free featurizer, before the name's slot is zeroed.
const MaxNameFeatures = 64

// FlowVerdict is what the per-flow sketch hands its observer when a gate decides a flow (ROADMAP16 decision 24): the
// integers a model needs, never a name or an address.
type FlowVerdict struct {
	// Flow joins a verdict with its FlowClose: a hash of the flow's 5-tuple under the session key.
	Flow uint64
	// Name is a hash of the normalized name under the session key: equal for every flow to the same name in the
	// session (the cadence of beacons), 0 when the flow is Unchecked.
	Name     uint64
	Proto    Proto
	Decision Decision
	// Service is the tracker catalogue's service id of a listed name, else 0.
	Service uint16
	// Features[:FeatureCount] are the name's hashed feature indices (DESIGN12 U9b, DESIGN13 C7).
	FeatureCount uint8
	Features     [MaxNameFeatures]uint16
	// HelloBytes is the size of the client's first flight: the ClientHello, the Initial's CRYPTO data or the HTTP/1
	// request head.
	HelloBytes uint32
	// AtMillis is the session's monotonic clock at the verdict, in milliseconds since the shield started.
	AtMillis uint32
}

// FlowClose is what the sketch hands its observer when a decided flow ends.
type FlowClose struct {
	Flow, Name uint64
	Proto      Proto
	Decision   Decision
	End        End
	// FirstUpBytes and FirstDownBytes are each direction's first flight: payload bytes before the other side's
	// next payload.
	FirstUpBytes, FirstDownBytes uint32
	// UpBytes and DownBytes are payload bytes; UpPackets and DownPackets count packets with payload.
	UpBytes, DownBytes     uint64
	UpPackets, DownPackets uint32
	// Exchanges counts request and response turns after the handshake, saturating at the maximum.
	Exchanges uint16
	// DurationMillis runs from the verdict to the end.
	DurationMillis uint32
}

// FlowObserver receives the shield's per-flow sketch: DESIGN12 U9b (core/trackerflow) is a model on it and DESIGN13
// C7(b) its rule baseline. core/mobile sets it on the shield, so the shield never imports the observer
// (TestShieldImports stays as it is).
//
// The shield calls an observer synchronously, once per decided flow and once when that flow ends; the pointers are
// valid only during the call. An observer must not block or allocate, and keeps only what its own bounded,
// age-limited, in-memory tables allow (never in Stats or the 统计中转). A panic in an observer disables that observer for the session and is reported; it never
// faults the shield (DESIGN12 U9b isolation).
type FlowObserver interface {
	FlowVerdict(v *FlowVerdict)
	FlowClosed(c *FlowClose)
}

// FlowSource is implemented by a shield that keeps per-flow sketches. SetFlowObserver replaces the observer; nil
// removes it.
type FlowSource interface {
	SetFlowObserver(o FlowObserver)
}

// Resolver is the in-core resolver's part of Hooks (DESIGN13 C4, D13-RESOLVE): Intercept takes the device's packets
// for the resolver's addresses, Divert the replies of the resolver's own client stack. core/mobile's hooks composer
// joins it with the shield's Outbound and Inbound; the resolver decides names through NameFilter and reaches its
// upstream only through an interface core/mobile wires (I1).
type Resolver interface {
	Intercept(packet []byte) bool
	Divert(packet []byte) bool
}

// NameFilter is the shield as the in-core resolver (core/resolver, dns track) asks it: the resolver imports the shield,
// never the reverse. A nil filter means encrypted-only: nothing is blocked. *Shield implements it; it counts what it
// decides in the shield's report (gates dns and cname).
type NameFilter interface {
	// Verdict decides a query name (DESIGN13 I6): block is true for a catalogue name not passed by the never-block
	// floor, this session's hosts, a pause or 放行; service is its catalogue id.
	Verdict(name []byte) (block bool, service uint16)
	// AnswerVerdict walks a full DNS response's CNAME chain and HTTPS/SVCB AliasMode targets (C5): block is true when
	// they reach a listed or cloaking zone and nothing passes it. Truncated, oversized, looping or unreadable
	// responses, and never-block questions or links, are never blocked.
	AnswerVerdict(msg []byte) (block bool, service uint16)
}

// Steerer is C8's decision (DESIGN13 §3.8): steering apps' own encrypted DNS back to the system resolver. The dns
// track implements it in core/resolver/steer.go (arming, the self-disarming valve, counts); the shield owns what is
// listed and the reset. core/mobile hands it over through the hooks composer. Called on the gate's goroutines; must
// not block or allocate. A nil Steerer is today's behaviour, byte for byte.
type Steerer interface {
	FlowStarted()                // every new device flow the gate sees (feeds the self-disarming valve)
	RefusePort(port uint16) bool // new TCP/UDP flow to port (true only for 853 while armed)
	// RefuseListed is not called until tracker-core carries the DoH/HTTPDNS lists; then only for names on them.
	RefuseListed(name []byte) bool // name (SNI, QUIC, HTTP Host; lowercase, no trailing dot) is on tracker-core's DoH/HTTPDNS lists; false for Private Relay, the session's DoH host, or when disarmed
}
