package cuventransport

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Feature negotiation between a Cuven client and relay. Both headers travel
// only inside TLS, on carrier requests (CONNECT-UDP on HTTP/3, the POST stream
// on HTTP/2) and on their authorized 200 responses. A relay never proxies
// either header to the decoy. Old relays ignore ClientHeader and send no
// RelayHeader; old clients send no ClientHeader and ignore RelayHeader.
const (
	// ClientHeader is sent on every carrier request, with a value of fixed
	// length, so the size of the encrypted request does not reveal the
	// level or the requests: "v=1, sid=<22 base64url characters>,
	// cover=<0|1|2>, x=<16 hex>, cm=<16 hex>, pqe=<8 hex>" (95 characters).
	// Clients before WP-NEG sent only the first three items (40 characters);
	// every relay since stage 1 ignores items it does not read.
	ClientHeader = "Cuven-Client"
	// RelayHeader is sent on every authorized 200 response of a carrier and
	// on every authorized answer of the speed test routes:
	// "v=1, tcp=<0|1>, takeover=<0|1>, cover=<0|1|2>", followed by
	// ", speed=1" when the relay serves the speed test routes. Without them,
	// as before them, the value is unchanged.
	RelayHeader = "Cuven-Relay"
	// SessionIDSize is the length of ClientFeatures.SessionID.
	SessionIDSize = 16
	// MaxCoverLevel is the highest obfuscation level the protocol defines.
	MaxCoverLevel = 2
	// RelayXHeader carries the relay's WP-NEG items, on the authorized 200
	// responses of the carriers (never on the speed test answers) and only
	// to clients that sent the x item: "v=1,
	// x=<16 hex>" followed by the optional items of RelayExtras. RelayHeader
	// stays frozen as of stage 11, so old clients, which drop every feature
	// when it exceeds 256 bytes, never see a new item.
	RelayXHeader = "Cuven-Relay-X"
	// maxFeatureHeader bounds the header values the parsers accept.
	maxFeatureHeader = 256
	// MaxRelayXHeader bounds RelayXHeader values. Every item at its widest
	// stays well inside it (TestRelayXMaximumWidth).
	MaxRelayXHeader = 512
	// MachineDigestSize is the length of ClientFeatures.MachineDigest.
	MachineDigestSize = 8
	// HopSecretSize is the length of RelayExtras.HopSecret.
	HopSecretSize = 32
	// MaxRelayAlternates bounds RelayExtras.Alternates.
	MaxRelayAlternates = 4
	// alternateEntrySize is one ae entry: the address as 16 bytes (IPv4 mapped) and the port, big endian.
	alternateEntrySize = 18
)

// NegBit is a position in the 64-bit negotiation sets of WP-NEG: the x=<16 hex> item a client adds to ClientHeader
// (what it supports or asks for) and the x item of the relay's Cuven-Relay-X header (what the relay grants, at the
// same positions). core/REGISTRY.md assigns the positions. Nothing sends or reads the sets yet, so relays and
// clients behave exactly as before.
type NegBit uint8

// Assigned positions. Bit 0 is never assigned (DESIGN15's pad bit was dropped: padding is shp or wsh); 15 to
// MaxNegBit are free.
const (
	NegMorph NegBit = 1  // DESIGN15 I2a: morphed first flight
	NegCW    NegBit = 2  // DESIGN15 I2b: WireGuard initiation coalesced with the carrier request
	NegCMR   NegBit = 3  // DESIGN15 cover-machine runtime; the cm= item stays the machine digest
	NegPQR   NegBit = 4  // DESIGN15 I12: post-quantum PSK ratchet
	NegBoot  NegBit = 5  // DESIGN14 R1 (DESIGN15 I4): QUIC handshake hiding bootstrap
	NegCH    NegBit = 6  // DESIGN15 I13: chain mode
	NegHop   NegBit = 7  // DESIGN15 I8: endpoint hopping
	NegTCC   NegBit = 8  // DESIGN15 I14: tunnel congestion control
	NegWSH   NegBit = 9  // DESIGN14 P5a: the relay pads downstream QUIC packets
	NegRot   NegBit = 10 // DESIGN14 P6: rotation-aware takeover ledger
	NegShp   NegBit = 11 // DESIGN12 U6: relay downstream size shaping
	NegPrs   NegBit = 12 // DESIGN12 U3c: relay-reported path statistics in DataReport envelopes
	NegRel   NegBit = 13 // DESIGN12 U7: the relay half of the release scheduler
	NegBB3   NegBit = 14 // DESIGN17 E4: downlink BBRv3 for this session (granted only once bbr3.GatePassed)
	NegPQI   NegBit = 15 // DESIGN19 PRIV-1: the PQ rotation rides the carrier connection, padded
	NegFEC   NegBit = 16 // DESIGN19 LOSSY-1 (fec_session.go): loss repair on the HTTPS/3 DATAGRAM path, SeqData and Repair
	NegDup   NegBit = 17 // DESIGN19 LOSSY-E: the relay duplicates flow-start messages toward this client
	NegSpl   NegBit = 18 // DESIGN19 option C (reserved): Split envelopes when a Data envelope exceeds the DATAGRAM room
	NegEV4   NegBit = 19 // ENVELOPE-V4: the 21 B envelope on the HTTPS carriers, granted per carrier kind
	NegE4C   NegBit = 20 // ENVELOPE-V4 §4.1a: with ev4, ChaCha20-Poly1305 instead of AES-256-GCM (client lacks hardware AES)
	NegTrm   NegBit = 21 // TCP-TERM (DECISIONS #7): the relay terminates TCP on CONNECT streams, 标准模式 only
	NegBB1   NegBit = 22 // Solomon push: the relay sends this session's downlink with BBRv1 (lossy or long paths)
	NegSpc   NegBit = 23 // r18 cold connect: with trm, the relay serves CONNECT streams sent before the session's 200
	NegUtm   NegBit = 24 // UDP-TERM (docs/design/UDP-TERM.md): with trm, the relay terminates UDP flows on CONNECT-UDP requests
	NegUfec  NegBit = 25 // UDP-TERM loss repair (udpterm_fec.go): with utm, FEC on terminated flows' own context IDs
	NegAlt   NegBit = 26 // 备用服务器地址 (security review M6): the relay sends its alternate addresses (ae) inside the tunnel
	// NegRCG asks for gated reliable carriage on HTTPS/3 (gated_carriage.go; 智能): fec, dup and spl stay, and each
	// sender moves its data envelopes to capsules on the request stream only while its path is lossy and it is
	// backlogged. No controller changes. Never granted together with rc.
	NegRCG NegBit = 27
	// NegRC asks for reliable download on HTTPS/3. The relay sends WireGuard ciphertext as capsules on the
	// request stream under BBRv1 (reliable_carriage.go). The client's upload is unchanged.
	NegRC NegBit = 39
	// NegOrd is R18 robustness's proposal for ordered release for LOSSY-1 (fec_order.go), with
	// fec: both sides release SeqData in sequence order, keep the resend ring at every level, and send under a
	// loss-tolerant controller. HTTPS/3 only, never with rc.
	NegOrd NegBit = 38

	// MaxNegBit is the last position of a set.
	MaxNegBit NegBit = 63
)

var negBitNames = [...]string{
	NegMorph: "morph", NegCW: "cw", NegCMR: "cmr", NegPQR: "pqr", NegBoot: "boot", NegCH: "ch", NegHop: "hop",
	NegTCC: "tcc", NegWSH: "wsh", NegRot: "rot", NegShp: "shp", NegPrs: "prs", NegRel: "rel",
	NegBB3: "bb3", NegPQI: "pqi", NegFEC: "fec", NegDup: "dup", NegSpl: "spl", NegEV4: "ev4", NegE4C: "e4c", NegTrm: "trm", NegBB1: "bb1", NegSpc: "spc",
	NegUtm: "utm", NegUfec: "ufec", NegAlt: "alt", NegRCG: "rcg",
	NegOrd: "ord", NegRC: "rc",
}

// String returns the position's name in core/REGISTRY.md, or "" when it is not assigned.
func (b NegBit) String() string {
	if int(b) < len(negBitNames) {
		return negBitNames[b]
	}
	return ""
}

// NegSet is a 64-bit negotiation set: bit b is position b of core/REGISTRY.md §1. A client's set says what it
// supports or asks for; a relay's says what it grants, always a subset of what the client asked for.
type NegSet uint64

// NegSetOf returns the set of the given positions. Positions outside 1..MaxNegBit are ignored.
func NegSetOf(bits ...NegBit) NegSet {
	var s NegSet
	for _, b := range bits {
		s = s.With(b)
	}
	return s
}

// Has reports whether s holds b. Position 0 and positions above MaxNegBit are never held.
func (s NegSet) Has(b NegBit) bool { return b != 0 && b <= MaxNegBit && s&(1<<b) != 0 }

// With returns s with b added. Position 0 and positions above MaxNegBit are ignored.
func (s NegSet) With(b NegBit) NegSet {
	if b == 0 || b > MaxNegBit {
		return s
	}
	return s | 1<<b
}

// Bits returns the positions s holds, in ascending order, without position 0.
func (s NegSet) Bits() []NegBit {
	var bits []NegBit
	for b := NegBit(1); b <= MaxNegBit; b++ {
		if s.Has(b) {
			bits = append(bits, b)
		}
	}
	return bits
}

// String names the positions of s, separated by '+' ("hop+pqr"); an unassigned position is written as its
// number. The empty set is "-".
func (s NegSet) String() string {
	var names []string
	for _, b := range s.Bits() {
		if name := b.String(); name != "" {
			names = append(names, name)
		} else {
			names = append(names, strconv.Itoa(int(b)))
		}
	}
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, "+")
}

// ClientFeatures is the value of ClientHeader.
type ClientFeatures struct {
	// SessionID identifies one device configuration. An authorized carrier
	// replaces an older one with the same identifier and key (session
	// takeover). All zero means none.
	SessionID [SessionIDSize]byte
	// CoverLevel is the obfuscation level the client asks the relay for,
	// from 0 to MaxCoverLevel.
	CoverLevel int
	// Negotiates is true when the parsed header carried the WP-NEG items
	// (x, cm, pqe): the client reads RelayXHeader. Header always sends them,
	// whatever this field says.
	Negotiates bool
	// Bits is the x item: the WP-NEG positions the client supports or asks
	// for. Position 0 is never sent.
	Bits NegSet
	// MachineDigest is the cm item: the digest of the client's cover
	// machine definitions, all zero for the built-in machines (WP-CMR).
	MachineDigest [MachineDigestSize]byte
	// PSKEpoch is the pqe item, reserved: clients send zero, and no relay
	// reads it (I12b keeps no key epoch on the wire).
	PSKEpoch uint32
}

// RelayFeatures is the value of RelayHeader. The zero value describes a relay
// that sent no valid header, such as an older relay.
type RelayFeatures struct {
	// Present is true when the response carried a valid RelayHeader.
	Present bool
	// TCP is true when the relay serves the HTTP/2 carrier on its TCP port.
	TCP bool
	// Takeover is true when the relay honours ClientFeatures.SessionID.
	Takeover bool
	// CoverLevel is the obfuscation level the relay granted, from 0 to
	// MaxCoverLevel: it sends downstream cover only at 1 or 2.
	CoverLevel int
	// Speed is true when the relay serves the speed test routes
	// (SpeedPathForKey) on its HTTPS ports. A relay without them, older or
	// not, sends no speed item, which parses as false.
	Speed bool
	// X is the relay's RelayXHeader, read only by ParseRelayHeaders. Its
	// zero value describes a relay that sent none, such as one from before
	// WP-NEG: it grants nothing.
	X RelayExtras
}

// Granted reports whether the relay granted position b. A relay without
// RelayXHeader grants nothing.
func (f RelayFeatures) Granted(b NegBit) bool { return f.Present && f.X.Present && f.X.Granted.Has(b) }

// Header formats f. Levels outside [0, MaxCoverLevel] are clamped. The
// WP-NEG items are always sent, at fixed width, so every request of one
// client version has the same length (TestClientHeaderFixedLength).
func (f ClientFeatures) Header() string {
	var pqe [4]byte
	binary.BigEndian.PutUint32(pqe[:], f.PSKEpoch)
	return "v=1, sid=" + base64.RawURLEncoding.EncodeToString(f.SessionID[:]) +
		", cover=" + strconv.Itoa(clampCoverLevel(f.CoverLevel)) +
		", x=" + formatNegSet(f.Bits&^1) +
		", cm=" + hex.EncodeToString(f.MachineDigest[:]) +
		", pqe=" + hex.EncodeToString(pqe[:])
}

// Header formats f. Present is implied. The speed item is sent only when
// set, so a relay without the speed test sends what it sent before it.
func (f RelayFeatures) Header() string {
	value := "v=1, tcp=" + featureBit(f.TCP) + ", takeover=" + featureBit(f.Takeover) +
		", cover=" + strconv.Itoa(clampCoverLevel(f.CoverLevel))
	if f.Speed {
		value += ", speed=1"
	}
	return value
}

// ParseClientFeatures parses a ClientHeader value. It reports false, and the
// relay then acts as for an old client (no takeover, level 0), when the value
// is absent or invalid.
func ParseClientFeatures(value string) (ClientFeatures, bool) {
	items, ok := featureItems(value)
	if !ok {
		return ClientFeatures{}, false
	}
	var f ClientFeatures
	sid, err := base64.RawURLEncoding.Strict().DecodeString(items["sid"])
	if err != nil || len(sid) != SessionIDSize {
		return ClientFeatures{}, false
	}
	copy(f.SessionID[:], sid)
	if f.CoverLevel, ok = parseCoverLevel(items["cover"]); !ok {
		return ClientFeatures{}, false
	}
	// The WP-NEG items count only together and valid; otherwise the client
	// is treated as one from before them (no Relay-X, nothing granted),
	// while its session id and level still count as they always did.
	bits, okX := parseNegSet(items["x"])
	var digest [MachineDigestSize]byte
	okCM := parseFixedHex(digest[:], items["cm"])
	var epoch [4]byte
	okPQE := parseFixedHex(epoch[:], items["pqe"])
	if okX && okCM && okPQE {
		f.Negotiates, f.Bits, f.MachineDigest, f.PSKEpoch = true, bits, digest, binary.BigEndian.Uint32(epoch[:])
	}
	return f, true
}

// ParseRelayFeatures parses a RelayHeader value. An absent or invalid value
// gives the zero RelayFeatures. The speed item is optional; when present it
// must be valid like the others.
func ParseRelayFeatures(value string) RelayFeatures {
	items, ok := featureItems(value)
	if !ok {
		return RelayFeatures{}
	}
	f := RelayFeatures{Present: true}
	var tcp, takeover, speed bool
	if f.CoverLevel, ok = parseCoverLevel(items["cover"]); !ok {
		return RelayFeatures{}
	}
	if tcp, ok = parseFeatureBit(items["tcp"]); !ok {
		return RelayFeatures{}
	}
	if takeover, ok = parseFeatureBit(items["takeover"]); !ok {
		return RelayFeatures{}
	}
	if value, present := items["speed"]; present {
		if speed, ok = parseFeatureBit(value); !ok {
			return RelayFeatures{}
		}
	}
	f.TCP, f.Takeover, f.Speed = tcp, takeover, speed
	return f
}

// ParseRelayHeaders parses the relay's RelayHeader and, when that is valid,
// its RelayXHeader. The granted set is limited to what client asked for, so a
// relay can never switch on something the client did not request.
func ParseRelayHeaders(header http.Header, client ClientFeatures) RelayFeatures {
	f := ParseRelayFeatures(header.Get(RelayHeader))
	if !f.Present {
		return RelayFeatures{}
	}
	if values := header.Values(RelayXHeader); len(values) == 1 {
		f.X = ParseRelayExtras(values[0])
		f.X.Granted &= client.Bits
		f.X.dropUngranted()
	}
	return f
}

// dropUngranted clears the optional items whose position e does not grant:
// hs, he, v6p and hr belong to hop, hops to ch, cg to cmr, ae to alt. tw has no
// position (it is DESIGN14 P3's endpoint) and stays.
func (e *RelayExtras) dropUngranted() {
	if !e.Granted.Has(NegHop) {
		e.HopSecret, e.HopEpoch, e.V6Prefix, e.HopPorts = [HopSecretSize]byte{}, 0, netip.Prefix{}, PortRange{}
	}
	if !e.Granted.Has(NegCH) {
		e.Hops = 0
	}
	if !e.Granted.Has(NegCMR) {
		e.CoverGrant = 0
	}
	if !e.Granted.Has(NegAlt) {
		e.Alternates = [MaxRelayAlternates]netip.AddrPort{}
	}
}

// featureItems splits "key=value, key=value". It fails when the value is too
// long, an item has no '=' or an empty key, a key repeats, or the version is
// not 1. Keys the caller does not read are ignored, so later versions can add
// items.
func featureItems(value string) (map[string]string, bool) {
	return featureItemsLimit(value, maxFeatureHeader)
}

func featureItemsLimit(value string, limit int) (map[string]string, bool) {
	if value == "" || len(value) > limit {
		return nil, false
	}
	items := make(map[string]string, 4)
	for item := range strings.SplitSeq(value, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok || key == "" {
			return nil, false
		}
		if _, repeated := items[key]; repeated {
			return nil, false
		}
		items[key] = val
	}
	return items, items["v"] == "1"
}

func parseCoverLevel(value string) (int, bool) {
	if len(value) != 1 || value[0] < '0' || value[0] > '0'+MaxCoverLevel {
		return 0, false
	}
	return int(value[0] - '0'), true
}

func parseFeatureBit(value string) (bool, bool) {
	switch value {
	case "0":
		return false, true
	case "1":
		return true, true
	default:
		return false, false
	}
}

func featureBit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func clampCoverLevel(level int) int {
	return min(max(level, 0), MaxCoverLevel)
}

// PortRange is an inclusive UDP port range, First ≤ Last.
type PortRange struct{ First, Last uint16 }

// IsZero reports whether r is unset.
func (r PortRange) IsZero() bool { return r == PortRange{} }

// RelayExtras is the value of RelayXHeader. The zero value describes a relay
// that sent none: it grants nothing. Items other than x are optional and
// belong to the work package of their position; a relay sends one only when
// it has a value for it.
type RelayExtras struct {
	// Present is true when the response carried a valid RelayXHeader.
	Present bool
	// Granted is the x item: the positions the relay grants, limited by
	// ParseRelayHeaders to those the client asked for.
	Granted NegSet
	// HopSecret is the hs item, 32 bytes in base64url: the relay-wide daily
	// hop secret of DESIGN15 I8 (WP-HOP). All zero means absent.
	HopSecret [HopSecretSize]byte
	// HopEpoch is the he item, 8 hex: the UTC day HopSecret belongs to.
	HopEpoch uint32
	// V6Prefix is the v6p item: the relay's routed IPv6 /64 for AnyIP hops.
	// The zero Prefix means absent.
	V6Prefix netip.Prefix
	// HopPorts is the hr item, "first-last": the UDP port range redirected
	// to the relay's port. The zero range means absent.
	HopPorts PortRange
	// Hops is the hops item, 1 to 9: how many relays the path crosses, for
	// display (DESIGN15 I13). Zero means absent.
	Hops int
	// CoverGrant is the cg item, 8 hex: the downstream cover rate the relay
	// lets this session's machines spend, in kbit/s (WP-CMR). Zero means
	// absent.
	CoverGrant uint32
	// Twin is the tw item: the address of the relay's Origin Twin endpoint
	// (DESIGN14 P3 shape T). The zero AddrPort means absent.
	Twin netip.AddrPort
	// Alternates is the ae item, belonging to alt: the relay's alternate addresses (备用服务器地址), the same relay
	// identity and keys at other addresses, in the relay's order; zero entries are absent and come last. Sent inside
	// the tunnel only, to an authorized session that asked for alt, so no code carries them (security review M6).
	// The item is base64url (no padding) of alternateEntrySize bytes per entry.
	Alternates [MaxRelayAlternates]netip.AddrPort
}

// AlternateList returns e's alternates.
func (e RelayExtras) AlternateList() []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range e.Alternates {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	return out
}

// validAlternate reports whether a may be an ae entry: a port, no zone, not IPv4-mapped, and not unspecified,
// multicast or link-local. Loopback and private addresses pass: the client drops an alternate whose scope differs
// from its primary's (core/wg alternates.go).
func validAlternate(a netip.AddrPort) bool {
	addr := a.Addr()
	return a.IsValid() && a.Port() != 0 && addr.Zone() == "" && !addr.Is4In6() && !addr.IsUnspecified() &&
		!addr.IsMulticast() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast()
}

// formatAlternates encodes the valid, distinct entries of list, or "" when there is none.
func formatAlternates(list [MaxRelayAlternates]netip.AddrPort) string {
	var raw []byte
	var seen []netip.AddrPort
	for _, a := range list {
		if !validAlternate(a) || slices.Contains(seen, a) {
			continue
		}
		seen = append(seen, a)
		addr := a.Addr().As16()
		raw = append(raw, addr[:]...)
		raw = binary.BigEndian.AppendUint16(raw, a.Port())
	}
	if len(raw) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// parseAlternates decodes an ae value: 1 to MaxRelayAlternates valid, distinct entries.
func parseAlternates(v string) (out [MaxRelayAlternates]netip.AddrPort, ok bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil || len(raw) == 0 || len(raw)%alternateEntrySize != 0 || len(raw)/alternateEntrySize > MaxRelayAlternates {
		return out, false
	}
	for i := range len(raw) / alternateEntrySize {
		entry := raw[i*alternateEntrySize : (i+1)*alternateEntrySize]
		addr := netip.AddrFrom16([16]byte(entry[:16]))
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		a := netip.AddrPortFrom(addr, binary.BigEndian.Uint16(entry[16:]))
		if !validAlternate(a) || slices.Contains(out[:i], a) {
			return [MaxRelayAlternates]netip.AddrPort{}, false
		}
		out[i] = a
	}
	return out, true
}

// Header formats e. Present is implied. Invalid optional items (a prefix that
// is not a masked IPv6 /64, an empty or reversed range, hops outside 1..9, a
// twin without a port) are left out.
func (e RelayExtras) Header() string {
	var b strings.Builder
	b.WriteString("v=1, x=")
	b.WriteString(formatNegSet(e.Granted &^ 1))
	if e.HopSecret != ([HopSecretSize]byte{}) {
		b.WriteString(", hs=")
		b.WriteString(base64.RawURLEncoding.EncodeToString(e.HopSecret[:]))
	}
	if e.HopEpoch != 0 {
		var epoch [4]byte
		binary.BigEndian.PutUint32(epoch[:], e.HopEpoch)
		b.WriteString(", he=")
		b.WriteString(hex.EncodeToString(epoch[:]))
	}
	if validV6Prefix(e.V6Prefix) {
		b.WriteString(", v6p=")
		b.WriteString(e.V6Prefix.String())
	}
	if validPortRange(e.HopPorts) {
		b.WriteString(", hr=")
		b.WriteString(strconv.Itoa(int(e.HopPorts.First)) + "-" + strconv.Itoa(int(e.HopPorts.Last)))
	}
	if e.Hops >= 1 && e.Hops <= 9 {
		b.WriteString(", hops=")
		b.WriteString(strconv.Itoa(e.Hops))
	}
	if e.CoverGrant != 0 {
		var grant [4]byte
		binary.BigEndian.PutUint32(grant[:], e.CoverGrant)
		b.WriteString(", cg=")
		b.WriteString(hex.EncodeToString(grant[:]))
	}
	if validTwin(e.Twin) {
		b.WriteString(", tw=")
		b.WriteString(e.Twin.String())
	}
	if ae := formatAlternates(e.Alternates); ae != "" {
		b.WriteString(", ae=")
		b.WriteString(ae)
	}
	return b.String()
}

// ParseRelayExtras parses a RelayXHeader value. An absent or invalid value,
// or one with any invalid item, gives the zero RelayExtras: the client then
// uses nothing the relay offered, which is today's behaviour. Unknown items
// are ignored.
func ParseRelayExtras(value string) RelayExtras {
	items, ok := featureItemsLimit(value, MaxRelayXHeader)
	if !ok {
		return RelayExtras{}
	}
	e := RelayExtras{Present: true}
	if e.Granted, ok = parseNegSet(items["x"]); !ok {
		return RelayExtras{}
	}
	if v, present := items["hs"]; present {
		secret, err := base64.RawURLEncoding.Strict().DecodeString(v)
		if err != nil || len(secret) != HopSecretSize || [HopSecretSize]byte(secret) == ([HopSecretSize]byte{}) {
			return RelayExtras{}
		}
		e.HopSecret = [HopSecretSize]byte(secret)
	}
	if v, present := items["he"]; present {
		if e.HopEpoch, ok = parseUint32Hex(v); !ok || e.HopEpoch == 0 {
			return RelayExtras{}
		}
	}
	if v, present := items["v6p"]; present {
		prefix, err := netip.ParsePrefix(v)
		if err != nil || !validV6Prefix(prefix) || prefix.String() != v {
			return RelayExtras{}
		}
		e.V6Prefix = prefix
	}
	if v, present := items["hr"]; present {
		first, last, cut := strings.Cut(v, "-")
		a, errA := parsePort(first)
		z, errZ := parsePort(last)
		e.HopPorts = PortRange{First: a, Last: z}
		if !cut || !errA || !errZ || !validPortRange(e.HopPorts) {
			return RelayExtras{}
		}
	}
	if v, present := items["hops"]; present {
		if len(v) != 1 || v[0] < '1' || v[0] > '9' {
			return RelayExtras{}
		}
		e.Hops = int(v[0] - '0')
	}
	if v, present := items["cg"]; present {
		if e.CoverGrant, ok = parseUint32Hex(v); !ok || e.CoverGrant == 0 {
			return RelayExtras{}
		}
	}
	if v, present := items["tw"]; present {
		twin, err := netip.ParseAddrPort(v)
		if err != nil || !validTwin(twin) || twin.String() != v {
			return RelayExtras{}
		}
		e.Twin = twin
	}
	if v, present := items["ae"]; present {
		if e.Alternates, ok = parseAlternates(v); !ok {
			return RelayExtras{}
		}
	}
	return e
}

func validV6Prefix(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == "" && p.Bits() == 64 &&
		p.Masked() == p && routable(p.Addr())
}

// routable refuses addresses a relay can never be reached at: unspecified, loopback, multicast and link-local.
func routable(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

func validPortRange(r PortRange) bool { return r.First != 0 && r.First <= r.Last }

func validTwin(a netip.AddrPort) bool {
	return a.IsValid() && a.Port() != 0 && a.Addr().Zone() == "" && !a.Addr().Is4In6() && routable(a.Addr())
}

// formatNegSet writes s as 16 lowercase hex digits.
func formatNegSet(s NegSet) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(s))
	return hex.EncodeToString(b[:])
}

// parseNegSet reads 16 lowercase hex digits. Position 0 is dropped.
func parseNegSet(value string) (NegSet, bool) {
	var b [8]byte
	if !parseFixedHex(b[:], value) {
		return 0, false
	}
	return NegSet(binary.BigEndian.Uint64(b[:])) &^ 1, true
}

func parseUint32Hex(value string) (uint32, bool) {
	var b [4]byte
	if !parseFixedHex(b[:], value) {
		return 0, false
	}
	return binary.BigEndian.Uint32(b[:]), true
}

// parseFixedHex fills dst from exactly 2·len(dst) lowercase hex digits.
func parseFixedHex(dst []byte, value string) bool {
	if len(value) != 2*len(dst) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	_, err := hex.Decode(dst, []byte(value))
	return err == nil
}

// parsePort reads a decimal port 1..65535 without sign or leading zero.
func parsePort(value string) (uint16, bool) {
	if value == "" || len(value) > 5 || value[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint16(n), true
}
