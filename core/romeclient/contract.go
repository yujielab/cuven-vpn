// Package romeclient is the Cuven Rome client for the iOS network extension (docs/roadmap/ROME-CLIENT.md; wire
// format docs/protocol/ROME-v1.md). A Session is a tunnel.Relay: core/tunnel's netstack terminates the device's TCP
// and UDP, and the session carries each TCP connection as a resumable CONNECT flow and each UDP destination as a
// flow on the session stream, over carrier Q (HTTP/3) or carrier T (HTTP/2 over TLS over TCP).
//
// This file is task R0, the contract the parallel tasks build against (ROME-CLIENT §11). It holds the types every
// task shares and the seams each task fills: R1/R2 (hs) the session and TCP flows, W1 (wire) the TicketStore, A1
// (agile) carrier T and the dial race, D1 (dns) the UDP mux, S1 (shield) the resume buffers. A seam is a function
// variable or an interface with a stub, so every task compiles and tests alone; a task replaces its stub, never
// another's.
package romeclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// CarrierKind is a connection's carrier.
type CarrierKind int

const (
	CarrierQ CarrierKind = iota + 1 // HTTP/3 over QUIC v1, UDP
	CarrierT                        // HTTP/2 over TLS 1.3 over TCP
)

func (k CarrierKind) String() string {
	switch k {
	case CarrierQ:
		return "q"
	case CarrierT:
		return "t"
	}
	return "?"
}

// Config is one Rome profile's session configuration. Link holds the secret seed: Config is never logged.
type Config struct {
	Link rome.Link
	// Order is the carriers to try, first preferred (A1 applies the head start and the blocked-QUIC memory). Empty:
	// what the link allows, Q first.
	Order []CarrierKind
	// HighSecurity (高安全模式): no tickets kept or exported, no 0-RTT (ROME-CLIENT §9).
	HighSecurity bool
	// AllowEarly permits 0-RTT. The engine sets it only in 标准模式 without the persona (the owner's 0-RTT ruling,
	// as wg's 快速恢复连接); off, a ticket is still used, after the handshake (R1).
	AllowEarly bool
	// Persona dials carrier Q with the browser persona's QUIC ClientHello and transport parameters (Initial capped
	// at 1200 B, lead 2026-12-07), never with 0-RTT, and carrier T with the persona's TLS hello. On Q it does so
	// whatever chrometls's process-wide QUIC switch says; an error fails the Q dial (the race falls back to T).
	Persona bool
	// DialFirst completes the device's TCP handshake only after the flow's 200 (spec §6.2; 连接前先确认目标).
	DialFirst bool
	// Tickets keeps tickets, the TLS session state and the server's settings (W1). Nil: memory only, no export.
	Tickets TicketStore
	// Network keys per-network memories (blocked QUIC, RTT); netpath.Hint's key. Empty: unknown network.
	Network string
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	// streamWindow is the receive window limit for this dial (S1, resume.go).
	// attachWith binds it to the connection before starting the carrier race.
	streamWindow func() (limit uint64, known bool)
	// demand reports whether something waits for the session (recover.go: recover-redial); New sets it.
	demand func() bool
	// quicProven is called when a carrier Q connection completed its handshake on this network after carrier T won
	// the race (race.go, settleQUIC); New sets it (recover.go: recover-return-q).
	quicProven func()
	// keepQUIC is offered the carrier Q connection that lost the race to T but completed its handshake within the
	// grace (race.go, settleQUIC), with rebind, which points the connection's receive-window limit at another
	// attachment's. It returns whether it took the connection; otherwise the race closes it, as before. New sets
	// it (recover.go: cold-keep-q).
	keepQUIC func(c Carrier, rebind func(limit func() (uint64, bool))) bool
}

// Stats are a session's counters for 监控 and 诊断: never addresses (ROME-CLIENT §8).
type Stats struct {
	Carrier       CarrierKind // current connection's carrier; 0 when detached
	Early         bool        // the current connection's session request went in 0-RTT and was accepted
	Resumed       int         // sessions resumed on a new connection
	FlowsResumed  int         // TCP flows carried across a reconnect
	FlowsLost     int         // TCP flows reset because they could not be resumed
	ActiveFlows   int
	Reconnections int
	UDP           UDPStats
}

// UDPStats are the session's UDP counters.
type UDPStats struct {
	QueueDrops uint64 // received payloads dropped at a full socket queue (udpQueue)
	// exp:udpfec: repairs and resends sent, payloads the repairs gave back.
	FECRepairs, FECRetransmits, FECRecovered uint64
	FECSplit                                 uint64 // payloads over the room sent in pieces
	FECGateOns                               uint64 // times this side's loss gate turned FEC on
	FitDrops                                 uint64 // exp:fit: device QUIC probes over the datagram room dropped
}

// ReconnectReason says why the engine asks the session to move to a new connection.
type ReconnectReason int

const (
	ReconnectPathChange ReconnectReason = iota + 1 // the device's network changed
	ReconnectWake                                  // the device woke and the path did not answer
	ReconnectDeadPath                              // no ROME_PONG for about 3 s with flows active
	ReconnectGoAway                                // ROME_GOAWAY reason 4, after retry_after_ms
)

// ErrNoDatagrams is returned by a Stream's datagram methods on carrier T (UDP payloads go in DATAGRAM capsules).
var ErrNoDatagrams = errors.New("romeclient: the carrier has no HTTP datagrams")

// ErrSessionEnded is returned once the session ended for good (Done closed).
var ErrSessionEnded = errors.New("romeclient: session ended")

// ---- Carrier seam (R1: carrier Q; A1: carrier T, the race) ----------------------------------------------------

// Carrier is one connection, on either carrier: TLS 1.3 with X25519MLKEM768 and the server authenticated (pin or
// WebPKI) before it is returned, except while a 0-RTT flight is pending.
type Carrier interface {
	Kind() CarrierKind
	// Open sends a request and returns its stream at once (pipelining, spec §5.4); Stream.Response waits for the
	// answer. On carrier Q before the handshake completes it may be sent in 0-RTT.
	Open(ctx context.Context, req *http.Request) (Stream, error)
	// Exporter is the TLS exporter of the stack that ran the handshake (spec §5.2).
	Exporter() rome.Exporter
	// ServerName is the SNI sent, lowercase, or "" (it is the A of spec §5.2).
	ServerName() string
	// HandshakeComplete is closed when the TLS handshake (1-RTT keys) completed with X25519MLKEM768 (spec §4.3). A
	// connection whose handshake completes with another group is closed instead (Done), never reported complete.
	HandshakeComplete() <-chan struct{}
	// Early reports whether the connection sent 0-RTT data the server accepted (valid after HandshakeComplete).
	Early() bool
	// ServerH3Settings is the server's HTTP/3 SETTINGS on carrier Q (for 0-RTT next time); nil on carrier T.
	ServerH3Settings() *http3.Settings
	// Close closes the connection without a session close (a lost connection: the session stays resumable).
	Close() error
	// Done is closed when the connection ended, for any reason.
	Done() <-chan struct{}
}

// Stream is one request stream: the session stream or a TCP flow.
type Stream interface {
	io.Reader // the response body
	io.Writer // the request body
	// Response waits for the response headers.
	Response(ctx context.Context) (*http.Response, error)
	// CloseWrite ends the request body (FIN / END_STREAM): the device half-closed (spec §6.4).
	CloseWrite() error
	// Reset aborts both directions (H3_CONNECT_ERROR / RST_STREAM CONNECT_ERROR).
	Reset()
	// SendDatagram and ReceiveDatagram are the session stream's HTTP Datagrams (carrier Q); ErrNoDatagrams on T.
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	// MaxDatagramPayload is the largest HTTP Datagram payload the path takes now; 0 on carrier T.
	MaxDatagramPayload() int
	// RaiseReceiveWindow grows the stream's receive window (patch 22 on Q; HTTP/2 window update on T). Resumable
	// flows keep it at most ¾ of RESUME_BUFFER and maxReceiveWindow (ROME-CLIENT §5).
	RaiseReceiveWindow(stream uint64)
}

// EarlyState is what a 0-RTT dial needs from the ticket store: the server's remembered HTTP/3 SETTINGS.
type EarlyState struct {
	Settings *http3.Settings
}

// DialFunc dials one carrier to one entrance address. early is nil unless the session sends 0-RTT.
type DialFunc func(ctx context.Context, cfg *Config, kind CarrierKind, addr netip.AddrPort, tlsCache tls.ClientSessionCache,
	early *EarlyState) (Carrier, error)

// dialers holds each carrier's dial: R1 registers carrier Q, A1 carrier T (each in its own file's init).
var dialers = map[CarrierKind]DialFunc{}

// dialCarrier dials kind with its registered dialer.
func dialCarrier(ctx context.Context, cfg *Config, kind CarrierKind, addr netip.AddrPort, cache tls.ClientSessionCache,
	early *EarlyState) (Carrier, error) {
	d := dialers[kind]
	if d == nil {
		return nil, fmt.Errorf("romeclient: carrier %v not implemented", kind)
	}
	return d(ctx, cfg, kind, addr, cache, early)
}

// dialRace is A1's seam: the entrance addresses in order, each with carrier Q first and T after the head start (or
// T at once on a network that remembers QUIC blocked), returning the first connection up. R1's stub tries the
// first address on the first carrier only.
var dialRace = func(ctx context.Context, cfg *Config, tlsCache tls.ClientSessionCache, early *EarlyState) (Carrier, error) {
	if len(cfg.Link.Hosts) == 0 {
		return nil, errors.New("romeclient: no entrance address")
	}
	kind := CarrierQ
	if len(cfg.Order) > 0 {
		kind = cfg.Order[0]
	}
	return dialCarrier(ctx, cfg, kind, netip.AddrPortFrom(cfg.Link.Hosts[0], cfg.Link.Port), tlsCache, early)
}

// ---- TicketStore seam (W1) -----------------------------------------------------------------------------------

// TicketStore keeps a profile's resumption state: at most two Rome tickets, the TLS session state and the server's
// settings, in memory, with Export/Import for the keychain (ROME-CLIENT §4). Safe for concurrent use.
type TicketStore interface {
	// TLSCache is the TLS session cache the carriers resume with.
	TLSCache() tls.ClientSessionCache
	// Take removes and returns the newest ticket (single use: taken before it is sent), and whether 0-RTT may be
	// sent with it (the server's EARLY_DATA was 1 and its HTTP/3 SETTINGS are remembered).
	Take() (ticket *rome.TicketCapsule, early *EarlyState, ok bool)
	// Put keeps a ticket from a ROME_TICKET capsule; the oldest beyond two is dropped.
	Put(t rome.TicketCapsule)
	// Remember keeps the server's ROME_SETTINGS and HTTP/3 SETTINGS of the current connection.
	Remember(settings rome.Settings, h3 *http3.Settings)
	// Forget drops everything (the key changed, or a type 1 login was refused).
	Forget()
	// Export returns the state for the keychain, bound to the link (nil when empty); Import restores it into an
	// empty store and imports nothing for another link.
	Export() []byte
	Import([]byte) error
}

// newTicketStore is W1's seam: the memory-only stub keeps nothing (every connection logs in with type 1).
var newTicketStore = func(rome.Link) TicketStore { return noTickets{} }

type noTickets struct{}

func (noTickets) TLSCache() tls.ClientSessionCache               { return nil }
func (noTickets) Take() (*rome.TicketCapsule, *EarlyState, bool) { return nil, nil, false }
func (noTickets) Put(rome.TicketCapsule)                         {}
func (noTickets) Remember(rome.Settings, *http3.Settings)        {}
func (noTickets) Forget()                                        {}
func (noTickets) Export() []byte                                 { return nil }
func (noTickets) Import([]byte) error                            { return nil }

// NewTicketStore returns the store for link (W1's implementation once it lands).
func NewTicketStore(link rome.Link) TicketStore { return newTicketStore(link) }

// ---- UDP seam (D1) -------------------------------------------------------------------------------------------

// udpMux maps the netstack's UDP sessions to Rome UDP flows on the session stream (spec §7). The session hands it
// the capsules and datagrams that belong to UDP and calls attach after every (re)attachment.
type udpMux interface {
	// open returns a tunnel.UDPSession whose Send(payload, "ip:port") opens one flow per destination.
	open() (tunnel.UDPSession, error)
	// attach starts using a new attachment: re-open resumable flows (flags bit 1) when it resumed the session
	// (Attachment.Resumed); payloads sent while detached were dropped (spec §7.3).
	attach(a Attachment)
	// detach stops sending: the connection is gone (payloads meanwhile are dropped, spec §7.3).
	detach()
	// datagram delivers one UDP payload (an HTTP Datagram or a DATAGRAM capsule, flow_id already parsed).
	datagram(a Attachment, flowID uint64, payload []byte)
	// capsule delivers ROME_UDP_STATUS and ROME_UDP_CLOSE.
	capsule(a Attachment, typ uint64, value []byte)
	// offerFEC reports UDP_FEC=1 on a, possibly before its attach.
	offerFEC(a Attachment)
	// counters returns the UDP counters for Stats.
	counters() UDPStats
	// close ends every UDP flow (session over).
	close()
}

// newUDPMux is D1's seam: the stub refuses UDP.
var newUDPMux = func(s *Session) udpMux { return noUDP{} }

type noUDP struct{}

func (noUDP) open() (tunnel.UDPSession, error) {
	return nil, errors.New("romeclient: UDP not implemented (D1)")
}
func (noUDP) attach(Attachment)                   {}
func (noUDP) detach()                             {}
func (noUDP) datagram(Attachment, uint64, []byte) {}
func (noUDP) capsule(Attachment, uint64, []byte)  {}
func (noUDP) close()                              {}
func (noUDP) offerFEC(Attachment)                 {}
func (noUDP) counters() UDPStats                  { return UDPStats{} }

// Capsule is one capsule for the session stream.
type Capsule struct {
	Type  uint64
	Value []byte
}

// Attachment is the session's current connection as the UDP mux and the flows see it.
type Attachment interface {
	Kind() CarrierKind
	// SendCapsule queues one capsule for the session stream's writer, in order with every other capsule; it waits
	// while the queue is full (the stream stalled), and fails once the attachment died.
	SendCapsule(typ uint64, value []byte) error
	// PostCapsules queues capsules as SendCapsule does but never waits (the session's run goroutine, review B):
	// false when the queue is full or the attachment died, and none was queued.
	PostCapsules(cs []Capsule) bool
	// SendDatagram sends an HTTP Datagram on the session stream (carrier Q), ErrNoDatagrams on T.
	SendDatagram(payload []byte) error
	MaxDatagramPayload() int
	// NextFlowID returns a new flow ID of the session (TCP and UDP share one space, never reused).
	NextFlowID() uint64
	// Resumed reports whether this attachment resumed the session (its flows may be re-requested, spec §8.2).
	Resumed() bool
}

// ---- Resume buffer seam (S1) ---------------------------------------------------------------------------------

// Client caps (ROME-CLIENT §5), to be tuned with 扩展资源 (S2).
const (
	maxSendBufferPerFlow = 256 << 10
	maxSendBufferTotal   = 4 << 20
	maxReceiveWindow     = 2 << 20
)

// resumeBuffer keeps one direction's sent-but-unacknowledged bytes of a resumable flow (spec §6.5), within the
// per-flow cap and the session's shared budget. Over either, it stops keeping (the flow stays fast and loses
// resumability). Safe for concurrent use.
type resumeBuffer interface {
	// Sent records b as sent at the current offset and returns that offset.
	Sent(b []byte) uint64
	// Acked drops everything below the peer's received offset.
	Acked(received uint64)
	// From returns the bytes from offset to the end, false when they are no longer kept.
	From(offset uint64) ([]byte, bool)
	// Resumable reports whether every unacknowledged byte is still kept.
	Resumable() bool
	// Unacked is how many sent bytes the peer has not acknowledged yet.
	Unacked() uint64
	// Release returns the buffer's share of the session budget (flow finished).
	Release()
}

// newResumeBuffer is S1's seam: the stub keeps nothing (no flow is resumable).
var newResumeBuffer = func(s *Session) resumeBuffer { return &noResume{} }

type noResume struct{ off uint64 }

func (n *noResume) Sent(b []byte) uint64 {
	o := n.off
	n.off += uint64(len(b))
	return o
}
func (n *noResume) Acked(uint64)               {}
func (n *noResume) From(uint64) ([]byte, bool) { return nil, false }
func (n *noResume) Resumable() bool            { return false }
func (n *noResume) Unacked() uint64            { return 0 } // nothing to resume, nothing to wait for
func (n *noResume) Release()                   {}

// ---- The session's surface (R1/R2; what mobile and tunnel use) -----------------------------------------------

// Relay returns the session as core/tunnel's relay.
func (s *Session) Relay() tunnel.Relay {
	return tunnel.Relay{OpenTCP: s.OpenTCP, OpenUDP: s.OpenUDP, Done: s.Done()}
}
