// Package persona is the closed declarative grammar of a Cuven handshake
// persona (DESIGN14 P1, the payload of the `fingerprint` module, X10): the TLS
// ClientHello templates of both carriers, the TLS record policy, the QUIC
// transport-parameter program, CID and Initial shape, the HTTP/2 first flight,
// the User-Agent and the carrier timing.
//
// A spec is data only: weighted enumerations, fixed positions and bounded
// sizes, with no expressions, loops or branches. Decode refuses unknown fields
// and trailing data; Validate enforces DESIGN14 §4's bounds, which are never
// weaker than the built-in's. The package imports only the standard library,
// so the module system can check a spec without linking a TLS stack;
// core/chrometls compiles a valid spec into a ClientHello.
package persona

// GrammarVersion is the newest grammar this core reads. Grammar 1 is the same
// without initial.firstPacketNumberLength, initial.chaos.head and
// initial.chaos.splits; this core reads all three, and refuses them in a
// grammar-1 spec. A core that reads
// only grammar 1 refuses a grammar-2 spec by its version.
const GrammarVersion = 2

// MaxSize bounds an encoded spec (the module's inflated cap is 64 KiB).
const MaxSize = 64 << 10

// Spec is one persona.
type Spec struct {
	// Grammar is 1 or GrammarVersion; a spec that uses grammar 2's fields
	// says 2.
	Grammar int `json:"grammar"`
	// Name names the population the persona wears, such as "chrome-desktop".
	Name string `json:"name"`
	// Source says where its values come from: a capture label such as
	// "chromium-158 loopback", or "utls HelloChrome_133" for the template
	// Cuven shipped before captures. Descriptive only.
	Source string `json:"source"`

	TCP  Hello `json:"tcp"`  // the TCP carrier's ClientHello (ALPN h2)
	QUIC Hello `json:"quic"` // the HTTP/3 carrier's ClientHello (ALPN h3)

	Record    Record    `json:"record"`
	Transport Transport `json:"transport"`
	Initial   Initial   `json:"initial"`
	H2        H2        `json:"h2"`
	// UserAgent is sent on requests that carry one; empty sends none.
	UserAgent string  `json:"userAgent"`
	Carrier   Carrier `json:"carrier"`
	// PacketSizes are optional 1-RTT packet size targets (DESIGN14 P5a),
	// strictly increasing; the shaper may only post-process its bucket draw
	// with them (ROADMAP16 decision 12). Empty: none.
	PacketSizes []int `json:"packetSizes,omitempty"`
}

// Hello is a ClientHello template.
type Hello struct {
	// CipherSuites in wire order; Grease (0x0a0a) marks a GREASE value.
	CipherSuites []uint16 `json:"cipherSuites"`
	// Extensions in template order.
	Extensions []Extension `json:"extensions"`
	// Shuffle is "none" (template order) or "chrome": every extension
	// except GREASE, padding and pre_shared_key is permuted uniformly on
	// each handshake, as Chrome does since version 106.
	Shuffle string `json:"shuffle"`
}

// Grease marks a GREASE value in a list (any of RFC 8701's 0x?a?a values is
// drawn per handshake).
const Grease = 0x0a0a

// Extension is one ClientHello extension of a closed set of types. Only the
// parameters of its type may be set.
type Extension struct {
	Type string `json:"type"`
	// Groups: supported_groups and key_share.
	Groups []uint16 `json:"groups,omitempty"`
	// Algorithms: signature_algorithms (SignatureScheme) and
	// compress_certificate (algorithm ids).
	Algorithms []uint16 `json:"algorithms,omitempty"`
	// Versions: supported_versions.
	Versions []uint16 `json:"versions,omitempty"`
	// Protocols: alpn (in order) and application_settings.
	Protocols []string `json:"protocols,omitempty"`
	// Codepoint: application_settings, 0x4469 (old) or 0x44cd (new).
	Codepoint uint16 `json:"codepoint,omitempty"`
	// Lengths: ech_grease payload lengths, one drawn per handshake.
	Lengths []uint16 `json:"lengths,omitempty"`
	// Data: an opaque extension's body, hexadecimal; Codepoint names it.
	Data string `json:"data,omitempty"`
}

// Extension types.
const (
	ExtGrease          = "grease"
	ExtServerName      = "server_name"
	ExtExtendedMaster  = "extended_master_secret"
	ExtRenegotiation   = "renegotiation_info"
	ExtSupportedGroups = "supported_groups"
	ExtPointFormats    = "ec_point_formats"
	ExtSessionTicket   = "session_ticket"
	ExtALPN            = "alpn"
	ExtStatusRequest   = "status_request"
	ExtSignatureAlgs   = "signature_algorithms"
	ExtSCT             = "signed_certificate_timestamp"
	ExtKeyShare        = "key_share"
	ExtPSKModes        = "psk_key_exchange_modes"
	ExtSupportedVers   = "supported_versions"
	ExtCompressCert    = "compress_certificate"
	ExtAppSettings     = "application_settings"
	ExtECHGrease       = "ech_grease"
	ExtQUICParams      = "quic_transport_parameters"
	ExtPadding         = "padding"
	ExtPreSharedKey    = "pre_shared_key"
	// ExtOpaque is an extension Cuven does not interpret, sent with a fixed
	// body, from a closed set of codepoints (OpaqueExtensions).
	ExtOpaque = "opaque"
)

// OpaqueExtensions are the codepoints an opaque extension may have, with the
// largest body each may carry: extensions Chromium sends that change nothing
// in a handshake with a Cuven relay (the relay ignores them).
var OpaqueExtensions = map[uint16]int{
	0x12e0: 16,  // seen empty in Chromium 158
	0xca34: 512, // a list of trust anchor identifiers (draft-ietf-tls-trust-anchor-ids)
}

// Shuffle modes.
const (
	ShuffleNone   = "none"
	ShuffleChrome = "chrome"
)

// Record is the TLS record policy of the TCP carrier (DESIGN14 P5b).
type Record struct {
	// DynamicSizing keeps Go's record-size ramp (1208, 2394, 3580 … bytes
	// over the first 128 KiB); false writes full records, as Chrome's
	// BoringSSL does.
	DynamicSizing bool `json:"dynamicSizing"`
}

// Transport is the QUIC transport-parameter program (quic-go patch 8). It
// fixes the order, the GREASE parameter and opaque parameters only: every
// semantic parameter is written from the live quic.Config, and Windows are
// the values that configuration takes (advertised and enforced alike).
type Transport struct {
	// Order lists parameter ids in wire order. Every parameter the
	// connection sends must be listed; GreaseID (31·N+27) marks where the
	// GREASE parameter goes.
	Order []uint64 `json:"order"`
	// GreaseLength bounds the GREASE parameter's random value length;
	// both zero sends an empty value.
	GreaseLength Range `json:"greaseLength"`
	// Opaque parameters, sent as given, from a closed set of ids.
	Opaque  []Opaque `json:"opaque,omitempty"`
	Windows Windows  `json:"windows"`
	// Shuffle permutes the whole order (GREASE included) per connection,
	// as Chromium does.
	Shuffle bool `json:"shuffle,omitempty"`
	// VersionInformation sends version_information (RFC 9368, id 0x11):
	// chosen QUIC v1, available v1 and a GREASE version. List 0x11 in Order.
	VersionInformation bool `json:"versionInformation,omitempty"`
	// Omit leaves out parameters quic-go writes, from a closed set:
	// active_connection_id_limit (0x0e; the peer then assumes 2, which only
	// lowers what it gives us) and max_ack_delay (0x0b; the peer assumes
	// 25 ms, 1 ms below quic-go's own bound).
	Omit []uint64 `json:"omit,omitempty"`
}

// Omittable are the parameters Transport.Omit may name.
var Omittable = []uint64{0x0b, 0x0e}

// GreaseID marks the GREASE transport parameter in Transport.Order.
const GreaseID = 27

// Opaque is a transport parameter with a fixed value.
type Opaque struct {
	ID uint64 `json:"id"`
	// Value is hexadecimal.
	Value string `json:"value"`
}

// Windows are the semantic transport parameters the persona sets. The idle
// timeout is not one of them: it stays Cuven's dead-path setting, and a
// difference from the population is a stated residual.
type Windows struct {
	InitialMaxData        uint64 `json:"initialMaxData"`
	InitialMaxStreamData  uint64 `json:"initialMaxStreamData"` // bidi local, bidi remote and uni
	InitialMaxStreamsBidi uint64 `json:"initialMaxStreamsBidi"`
	InitialMaxStreamsUni  uint64 `json:"initialMaxStreamsUni"`
	// MaxUDPPayloadSize and MaxDatagramFrameSize may advertise more than
	// quic-go enforces (up to 1472 and 65536): a Cuven relay never sends
	// a packet above 1452 bytes, quic-go's own limit, whatever is advertised.
	MaxUDPPayloadSize       uint64 `json:"maxUdpPayloadSize"`
	MaxDatagramFrameSize    uint64 `json:"maxDatagramFrameSize"`
	ActiveConnectionIDLimit uint64 `json:"activeConnectionIdLimit"`
}

// Initial is the client's CID and Initial shape (quic-go patches 9 and 13).
type Initial struct {
	DCIDLength int `json:"dcidLength"` // 8–20
	// FirstPacketNumber is the packet number of the client's first Initial (0–16; Chromium 158 sends 1).
	FirstPacketNumber int `json:"firstPacketNumber,omitempty"`
	// FirstPacketNumberLength is the length in bytes (1–4) of the first Initial's packet number; 0 keeps quic-go's
	// (2). Chromium 158 sends 1, then 2 (quic-go patch 30).
	FirstPacketNumberLength int `json:"firstPacketNumberLength,omitempty"`
	SCIDLength              int `json:"scidLength"` // 0 or 8
	// PacketSize is the size of every Initial datagram, 1200–1452.
	PacketSize int `json:"packetSize"`
	// Fragments bounds the CRYPTO frames the ClientHello is split into
	// (one count drawn uniformly per handshake); Shuffle permutes them.
	Fragments Range `json:"fragments"`
	Shuffle   bool  `json:"shuffle"`
	// Pings bounds the PING frames interleaved with the fragments.
	Pings Range `json:"pings"`
	// Chaos, when set, replaces Fragments, Shuffle and Pings: the whole
	// first flight is laid out across packets as Chromium does it (quic-go
	// patch 9's InitialPlan), each range drawn per connection.
	Chaos *Chaos `json:"chaos,omitempty"`
}

// Chaos describes a first flight spread over several Initial packets: the
// ClientHello cut into pieces placed in any packet in any order, with PINGs
// and PADDING runs between them and the rest of each packet's room as one
// more PADDING run at a random place.
type Chaos struct {
	Packets       Range `json:"packets"`       // Initial packets in the first flight
	Pieces        Range `json:"pieces"`        // CRYPTO pieces per packet
	Pings         Range `json:"pings"`         // PINGs per packet
	Paddings      Range `json:"paddings"`      // PADDING runs per packet, besides the fill
	PaddingLength Range `json:"paddingLength"` // bytes per PADDING run
	// Head, when set, lays a two-packet flight out as Chromium does: the
	// first packet carries the hello's first Head bytes and its tail, ⌊n/2⌋
	// − 2 of the hello's n bytes together, the second packet the middle;
	// each packet's bytes are cut into its pieces in random order. Without it
	// the pieces go to random packets.
	Head Range `json:"head,omitempty"`
	// Splits, when set (with Head), lays each packet out as Chromium's chaos
	// protection does (QUICHE's QuicChaosProtector, as the captures show it):
	// the packet's ranges are cut Splits times, each time a random piece at a
	// random point (a 1-byte piece drawn is not cut, and that cut is lost),
	// Pings PINGs are added, then each frame in turn takes a PADDING run of a
	// random length up to what is left of the packet, possibly none, what is
	// left after the last is one more run, and the packet's frames are
	// shuffled. Pieces, Paddings and PaddingLength are then not used.
	Splits Range `json:"splits,omitempty"`
}

// H2 is the HTTP/2 first flight (DESIGN14 P5b, h2lite).
type H2 struct {
	// Settings in wire order.
	Settings []Setting `json:"settings"`
	// WindowUpdate is the connection WINDOW_UPDATE increment sent with the
	// preface; 0 sends none.
	WindowUpdate uint32 `json:"windowUpdate"`
	// PseudoHeaderOrder is a permutation of ":method", ":authority",
	// ":scheme", ":path" (":protocol" follows ":method" when present).
	PseudoHeaderOrder []string `json:"pseudoHeaderOrder"`
}

// Setting is one HTTP/2 setting.
type Setting struct {
	ID    uint16 `json:"id"`
	Value uint32 `json:"value"`
}

// Carrier is the persona's carrier timing, inside the throttle bounds.
type Carrier struct {
	// RaceDelayMs is how long the TCP carrier waits for QUIC before racing.
	RaceDelayMs int `json:"raceDelayMs"`
	// BrokenBackoffSec is how long QUIC counts as broken after a failure.
	BrokenBackoffSec int `json:"brokenBackoffSec"`
}

// codepoints are the TLS extension types of the persona's named extension types (GREASE, application_settings and
// opaque extensions carry their own: see Extension.TLSType).
var codepoints = map[string]uint16{
	ExtServerName: 0, ExtExtendedMaster: 23, ExtRenegotiation: 0xff01,
	ExtSupportedGroups: 10, ExtPointFormats: 11, ExtSessionTicket: 35,
	ExtALPN: 16, ExtStatusRequest: 5, ExtSignatureAlgs: 13, ExtSCT: 18,
	ExtKeyShare: 51, ExtPSKModes: 45, ExtSupportedVers: 43, ExtCompressCert: 27,
	ExtECHGrease: 0xfe0d, ExtQUICParams: 57, ExtPadding: 21, ExtPreSharedKey: 41,
}

// TLSType returns the extension's TLS type; ok is false for GREASE, whose value is drawn per handshake.
func (e Extension) TLSType() (uint16, bool) {
	switch e.Type {
	case ExtGrease:
		return 0, false
	case ExtAppSettings, ExtOpaque:
		return e.Codepoint, true
	}
	c, ok := codepoints[e.Type]
	return c, ok
}
