package cuventransport

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFeatureHeadersRoundTrip(t *testing.T) {
	var sid [SessionIDSize]byte
	for i := range sid {
		sid[i] = byte(0xf0 + i)
	}
	for level := range MaxCoverLevel + 1 {
		client := ClientFeatures{SessionID: sid, CoverLevel: level, Negotiates: true,
			Bits: NegSetOf(NegHop, NegPQR), MachineDigest: [MachineDigestSize]byte{1, 2}, PSKEpoch: 7}
		value := client.Header()
		// Fixed length at every level, so the request size reveals nothing.
		if len(value) != clientHeaderLength {
			t.Fatalf("level %d: %q has %d characters, want %d", level, value, len(value), clientHeaderLength)
		}
		parsed, ok := ParseClientFeatures(value)
		if !ok || parsed != client {
			t.Fatalf("level %d: parsed %+v, %v", level, parsed, ok)
		}
		for _, tcp := range []bool{false, true} {
			for _, speed := range []bool{false, true} {
				relay := RelayFeatures{Present: true, TCP: tcp, Takeover: true, CoverLevel: level, Speed: speed}
				if got := ParseRelayFeatures(relay.Header()); got != relay {
					t.Fatalf("relay %+v parsed as %+v", relay, got)
				}
			}
		}
	}
	// Levels outside the range are clamped when formatted.
	if got, _ := ParseClientFeatures(ClientFeatures{CoverLevel: 7}.Header()); got.CoverLevel != MaxCoverLevel || !got.Negotiates {
		t.Fatalf("level 7 formatted as %d", got.CoverLevel)
	}
	if got := ParseRelayFeatures(RelayFeatures{CoverLevel: -1}.Header()); !got.Present || got.CoverLevel != 0 {
		t.Fatalf("level -1 formatted as %+v", got)
	}
}

func TestFeatureHeadersRejectInvalidValues(t *testing.T) {
	sid := base64.RawURLEncoding.EncodeToString(make([]byte, SessionIDSize))
	for _, value := range []string{
		"",
		"v=2, sid=" + sid + ", cover=1",
		"sid=" + sid + ", cover=1",
		"v=1, v=1, sid=" + sid + ", cover=1",
		"v=1, sid=" + sid + ", sid=" + sid + ", cover=1",
		"v=1, sid=" + sid[:21] + ", cover=1",
		"v=1, sid=" + sid + "AA, cover=1",
		"v=1, sid=" + strings.Repeat("+", 22) + ", cover=1",
		"v=1, sid=" + sid + ", cover=3",
		"v=1, sid=" + sid + ", cover=01",
		"v=1, sid=" + sid + ", cover=x",
		"v=1, sid=" + sid,
		"v=1, sid=" + sid + ", cover=1, broken",
		"v=1, sid=" + sid + ", =1, cover=1",
		"v=1, sid=" + sid + ", cover=1, pad=" + strings.Repeat("x", 256),
	} {
		if f, ok := ParseClientFeatures(value); ok {
			t.Fatalf("accepted client header %q as %+v", value, f)
		}
	}
	for _, value := range []string{
		"",
		"v=0, tcp=1, takeover=1, cover=1",
		"v=1, tcp=2, takeover=1, cover=1",
		"v=1, tcp=1, takeover=yes, cover=1",
		"v=1, tcp=1, takeover=1, cover=9",
		"v=1, tcp=1, tcp=1, takeover=1, cover=1",
		"v=1, tcp=1, cover=1",
		"v=1, tcp=1, takeover=1, cover=1, speed=2",
		"v=1, tcp=1, takeover=1, cover=1, speed=",
		"v=1, tcp=1, takeover=1, cover=1, speed=1, speed=1",
	} {
		if f := ParseRelayFeatures(value); f != (RelayFeatures{}) {
			t.Fatalf("accepted relay header %q as %+v", value, f)
		}
	}
	// Unknown keys are ignored, so later versions can add items.
	if f, ok := ParseClientFeatures("v=1, sid=" + sid + ", cover=2, future=x"); !ok || f.CoverLevel != 2 {
		t.Fatalf("unknown key rejected: %+v %v", f, ok)
	}
	if f := ParseRelayFeatures("future=1, v=1, tcp=1, takeover=0, cover=0"); !f.Present || !f.TCP || f.Takeover {
		t.Fatalf("unknown key rejected: %+v", f)
	}
}

// A relay from before the speed test sends no speed item: its header still
// parses, without Speed. A client from before the speed test reads the new
// header as it read the old one, because unknown items are ignored.
func TestRelayFeaturesSpeedCompatibility(t *testing.T) {
	old := ParseRelayFeatures("v=1, tcp=1, takeover=1, cover=2")
	if want := (RelayFeatures{Present: true, TCP: true, Takeover: true, CoverLevel: 2}); old != want {
		t.Fatalf("old relay header parsed as %+v", old)
	}
	value := RelayFeatures{TCP: true, Takeover: true, CoverLevel: 1, Speed: true}.Header()
	if value != "v=1, tcp=1, takeover=1, cover=1, speed=1" {
		t.Fatalf("header %q", value)
	}
	items, ok := featureItems(value)
	if !ok || items["tcp"] != "1" || items["takeover"] != "1" || items["cover"] != "1" {
		t.Fatalf("an old client's view of %q: %v %v", value, items, ok)
	}
}

// TestRelayHeaderFrozen pins Cuven-Relay as of wf11 (ROADMAP16 §1.3): the items
// v, tcp, takeover, cover and the optional speed, in this order and spelling,
// and nothing else. A value over 256 bytes makes old clients drop every
// feature, so new relay items go only in Cuven-Relay-X; operator-side changes
// such as the missing-decoy warning (DESIGN14 P4a) never reach the header.
func TestRelayHeaderFrozen(t *testing.T) {
	frozen := []string{
		"v=1, tcp=0, takeover=0, cover=0", "v=1, tcp=0, takeover=0, cover=0, speed=1",
		"v=1, tcp=0, takeover=0, cover=1", "v=1, tcp=0, takeover=0, cover=1, speed=1",
		"v=1, tcp=0, takeover=0, cover=2", "v=1, tcp=0, takeover=0, cover=2, speed=1",
		"v=1, tcp=0, takeover=1, cover=0", "v=1, tcp=0, takeover=1, cover=0, speed=1",
		"v=1, tcp=0, takeover=1, cover=1", "v=1, tcp=0, takeover=1, cover=1, speed=1",
		"v=1, tcp=0, takeover=1, cover=2", "v=1, tcp=0, takeover=1, cover=2, speed=1",
		"v=1, tcp=1, takeover=0, cover=0", "v=1, tcp=1, takeover=0, cover=0, speed=1",
		"v=1, tcp=1, takeover=0, cover=1", "v=1, tcp=1, takeover=0, cover=1, speed=1",
		"v=1, tcp=1, takeover=0, cover=2", "v=1, tcp=1, takeover=0, cover=2, speed=1",
		"v=1, tcp=1, takeover=1, cover=0", "v=1, tcp=1, takeover=1, cover=0, speed=1",
		"v=1, tcp=1, takeover=1, cover=1", "v=1, tcp=1, takeover=1, cover=1, speed=1",
		"v=1, tcp=1, takeover=1, cover=2", "v=1, tcp=1, takeover=1, cover=2, speed=1",
	}
	var got []string
	for _, tcp := range []bool{false, true} {
		for _, takeover := range []bool{false, true} {
			for level := range MaxCoverLevel + 1 {
				for _, speed := range []bool{false, true} {
					f := RelayFeatures{Present: true, TCP: tcp, Takeover: takeover, CoverLevel: level, Speed: speed}
					value := f.Header()
					got = append(got, value)
					// X never reaches Cuven-Relay, however wide it is.
					withX := f
					withX.X = widestRelayExtras()
					withX.X.Granted = ^NegSet(0)
					if x := withX.Header(); x != value {
						t.Fatalf("Relay-X leaked into Cuven-Relay: %q, want %q", x, value)
					}
					if parsed := ParseRelayFeatures(value); parsed != f {
						t.Fatalf("%q parsed as %+v", value, parsed)
					}
					if len(value) > 40 || len(value) > maxFeatureHeader {
						t.Fatalf("%q is %d bytes", value, len(value))
					}
				}
			}
		}
	}
	if !slices.Equal(got, frozen) {
		t.Fatalf("Cuven-Relay values changed:\n%q\nwant\n%q", got, frozen)
	}
	// The value has these fields and no others: a new field would be a new
	// item, which belongs in Cuven-Relay-X.
	var fields []string
	for f := range reflect.TypeFor[RelayFeatures]().Fields() {
		fields = append(fields, f.Name)
	}
	// X is the separately parsed Cuven-Relay-X value (ParseRelayHeaders); Header never serialises it into
	// Cuven-Relay, as the frozen values above show.
	if want := []string{"Present", "TCP", "Takeover", "CoverLevel", "Speed", "X"}; !slices.Equal(fields, want) {
		t.Fatalf("RelayFeatures fields %v, want %v", fields, want)
	}
	if RelayHeader != "Cuven-Relay" {
		t.Fatalf("RelayHeader = %q", RelayHeader)
	}
}

// TestNegBitNames checks the assigned positions of core/REGISTRY.md: unique names, bit 0 and 27 to 63 unassigned,
// apart from the R18 proposals listed in proposed (each has its REGISTRY.md row, marked as not assigned by the lead).
func TestNegBitNames(t *testing.T) {
	proposed := map[NegBit]bool{NegOrd: true, NegRC: true}
	seen := map[string]NegBit{}
	for b := NegBit(0); b <= MaxNegBit; b++ {
		name := b.String()
		if (b == 0 || b > NegAlt && !proposed[b]) != (name == "") {
			t.Fatalf("bit %d has name %q", b, name)
		}
		if name == "" {
			continue
		}
		if other, dup := seen[name]; dup {
			t.Fatalf("bits %d and %d are both %q", other, b, name)
		}
		seen[name] = b
	}
	if len(seen) != 26+len(proposed) || NegBit(MaxNegBit+1).String() != "" {
		t.Fatalf("assigned bits: %v", seen)
	}
}

// clientHeaderLength is the length of every ClientHeader value of this client version (ROADMAP16 §1.3: one length
// per client version, < 256 bytes).
const clientHeaderLength = 95

// TestClientHeaderFixedLength checks that no field changes the header's length: the empty value, the widest value
// and random values all format to clientHeaderLength characters.
func TestClientHeaderFixedLength(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	values := []ClientFeatures{
		{},
		{SessionID: [SessionIDSize]byte{0xff, 0xff}, CoverLevel: MaxCoverLevel, Bits: ^NegSet(0),
			MachineDigest: [MachineDigestSize]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, PSKEpoch: ^uint32(0)},
	}
	for range 1000 {
		var f ClientFeatures
		for i := range f.SessionID {
			f.SessionID[i] = byte(rng.Uint32())
		}
		for i := range f.MachineDigest {
			f.MachineDigest[i] = byte(rng.Uint32())
		}
		f.CoverLevel, f.Bits, f.PSKEpoch = rng.IntN(5)-1, NegSet(rng.Uint64()), rng.Uint32()
		values = append(values, f)
	}
	for _, f := range values {
		value := f.Header()
		if len(value) != clientHeaderLength || len(value) >= maxFeatureHeader {
			t.Fatalf("%+v: %q has %d characters, want %d", f, value, len(value), clientHeaderLength)
		}
		parsed, ok := ParseClientFeatures(value)
		if !ok || !parsed.Negotiates || parsed.Bits != f.Bits&^1 || parsed.PSKEpoch != f.PSKEpoch ||
			parsed.MachineDigest != f.MachineDigest || parsed.SessionID != f.SessionID {
			t.Fatalf("%+v parsed as %+v, %v", f, parsed, ok)
		}
	}
}

// parseClientFeaturesCAA0D38 is ParseClientFeatures and featureItems as of caa0d38 (the stage 10 base of
// ROADMAP16), verbatim but for the names; the stage 11 relays and the W0 head parse ClientHeader the same way.
// TestOldRelaysReadNewClientHeader runs it on today's header.
func parseClientFeaturesCAA0D38(value string) (ClientFeatures, bool) {
	featureItems := func(value string) (map[string]string, bool) {
		if value == "" || len(value) > 256 {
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
	return f, true
}

// TestOldRelaysReadNewClientHeader is the header half of the compatibility matrix (ROADMAP16 §1.3 item 10): the
// WP-NEG items are sent before any relay header is seen, so a relay from caa0d38 or a later tag must read the new
// header exactly as the old one: same session id, same level, valid.
func TestOldRelaysReadNewClientHeader(t *testing.T) {
	for level := range MaxCoverLevel + 1 {
		f := ClientFeatures{SessionID: [SessionIDSize]byte{9, 8, 7}, CoverLevel: level, Bits: ^NegSet(0),
			MachineDigest: [MachineDigestSize]byte{0xff}, PSKEpoch: ^uint32(0)}
		old, ok := parseClientFeaturesCAA0D38(f.Header())
		want := ClientFeatures{SessionID: f.SessionID, CoverLevel: level}
		if !ok || old != want {
			t.Fatalf("level %d: an old relay parsed %q as %+v, %v", level, f.Header(), old, ok)
		}
	}
	// And a new relay reads an old client's header as an old client.
	value := "v=1, sid=" + base64.RawURLEncoding.EncodeToString(make([]byte, SessionIDSize)) + ", cover=1"
	if f, ok := ParseClientFeatures(value); !ok || f.Negotiates || f.Bits != 0 || f.CoverLevel != 1 {
		t.Fatalf("old client header parsed as %+v, %v", f, ok)
	}
}

func TestClientHeaderRejectsInvalidNegotiationItems(t *testing.T) {
	base := "v=1, sid=" + base64.RawURLEncoding.EncodeToString(make([]byte, SessionIDSize)) + ", cover=1"
	x, cm, pqe := ", x=0000000000000010", ", cm=0000000000000000", ", pqe=00000000"
	if f, ok := ParseClientFeatures(base + x + cm + pqe); !ok || f.Bits != NegSetOf(NegPQR) {
		t.Fatalf("valid items parsed as %+v, %v", f, ok)
	}
	for _, value := range []string{
		base + x,
		base + x + cm,
		base + cm + pqe,
		base + ", x=000000000000001" + cm + pqe,
		base + ", x=00000000000000100" + cm + pqe,
		base + ", x=000000000000001A" + cm + pqe,
		base + ", x=+00000000000001a" + cm + pqe,
		base + x + ", cm=00000000000000g0" + pqe,
		base + x + cm + ", pqe=0000000",
		base + x + cm + ", pqe=",
	} {
		// The header stays valid, as an old client's: session id and level count, nothing is negotiated.
		if f, ok := ParseClientFeatures(value); !ok || f.Negotiates || f.Bits != 0 || f.CoverLevel != 1 {
			t.Fatalf("parsed %q as %+v, %v", value, f, ok)
		}
	}
	// A repeated key voids the whole header, as it always has.
	if f, ok := ParseClientFeatures(base + x + x + cm + pqe); ok {
		t.Fatalf("repeated x accepted as %+v", f)
	}
	// Position 0 is never read.
	if f, ok := ParseClientFeatures(base + ", x=0000000000000001" + cm + pqe); !ok || f.Bits != 0 {
		t.Fatalf("position 0 parsed as %+v, %v", f, ok)
	}
}

// widestRelayExtras has every Cuven-Relay-X item at its maximum width.
func widestRelayExtras() RelayExtras {
	var secret [HopSecretSize]byte
	for i := range secret {
		secret[i] = 0xff
	}
	return RelayExtras{
		Present: true, Granted: ^NegSet(0) &^ 1, HopSecret: secret, HopEpoch: ^uint32(0),
		V6Prefix:   netip.MustParsePrefix("efff:ffff:ffff:ffff::/64"),
		HopPorts:   PortRange{First: 65535, Last: 65535},
		Hops:       9,
		CoverGrant: ^uint32(0),
		Twin:       netip.MustParseAddrPort("[efff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"),
		Alternates: [MaxRelayAlternates]netip.AddrPort{
			netip.MustParseAddrPort("[efff:ffff:ffff:ffff:ffff:ffff:ffff:fff1]:65535"),
			netip.MustParseAddrPort("[efff:ffff:ffff:ffff:ffff:ffff:ffff:fff2]:65535"),
			netip.MustParseAddrPort("[efff:ffff:ffff:ffff:ffff:ffff:ffff:fff3]:65535"),
			netip.MustParseAddrPort("[efff:ffff:ffff:ffff:ffff:ffff:ffff:fff4]:65535"),
		},
	}
}

// TestRelayXMaximumWidth checks the ROADMAP16 §1.3 budget with every key at its widest, and that the widest value
// still round-trips.
func TestRelayXMaximumWidth(t *testing.T) {
	e := widestRelayExtras()
	value := e.Header()
	if len(value) > MaxRelayXHeader {
		t.Fatalf("widest Cuven-Relay-X has %d bytes, budget %d: %q", len(value), MaxRelayXHeader, value)
	}
	for _, key := range []string{"x=", "hs=", "he=", "v6p=", "hr=", "hops=", "cg=", "tw=", "ae="} {
		if !strings.Contains(value, " "+key) {
			t.Fatalf("widest value lacks %s: %q", key, value)
		}
	}
	if got := ParseRelayExtras(value); got != e {
		t.Fatalf("%q parsed as %+v", value, got)
	}
	// Leave a margin for later items: five eighths of the budget (ae, four IPv6 alternates, takes 101 B of it).
	if len(value) > MaxRelayXHeader*5/8 {
		t.Fatalf("widest Cuven-Relay-X has %d bytes; more than five eighths of the budget", len(value))
	}
}

func TestRelayExtrasRoundTripAndRejects(t *testing.T) {
	for _, e := range []RelayExtras{
		{Present: true},
		{Present: true, Granted: NegSetOf(NegHop), HopEpoch: 20424, HopPorts: PortRange{20000, 20100}},
		{Present: true, Granted: NegSetOf(NegCH), Hops: 2},
		{Present: true, Twin: netip.MustParseAddrPort("192.0.2.1:443")},
		{Present: true, V6Prefix: netip.MustParsePrefix("2001:db8:1:2::/64")},
		{Present: true, Granted: NegSetOf(NegAlt), Alternates: [MaxRelayAlternates]netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.7:443"), netip.MustParseAddrPort("[2001:db8::7]:8443")}},
	} {
		if got := ParseRelayExtras(e.Header()); got != e {
			t.Fatalf("%+v → %q → %+v", e, e.Header(), got)
		}
	}
	if (RelayExtras{}).Header() != "v=1, x=0000000000000000" {
		t.Fatalf("empty header %q", RelayExtras{}.Header())
	}
	// Invalid optional values are not formatted.
	bad := RelayExtras{V6Prefix: netip.MustParsePrefix("2001:db8::/48"), HopPorts: PortRange{9, 8}, Hops: 10,
		Twin: netip.MustParseAddrPort("[::ffff:192.0.2.1]:443")}
	if bad.Header() != "v=1, x=0000000000000000" {
		t.Fatalf("invalid items formatted: %q", bad.Header())
	}
	x := "v=1, x=0000000000000080"
	for _, value := range []string{
		"",
		"v=2, x=0000000000000080",
		"v=1",
		"v=1, x=80",
		x + ", hs=AAAA",
		x + ", hs=" + strings.Repeat("A", 43),
		x + ", he=00000000",
		x + ", he=0000004G",
		x + ", v6p=2001:db8::/48",
		x + ", v6p=2001:db8::1/64",
		x + ", v6p=192.0.2.0/24",
		x + ", v6p=2001:0db8::/64",
		x + ", hr=0-10",
		x + ", hr=10-9",
		x + ", hr=010-20",
		x + ", hr=10",
		x + ", hr=10-65536",
		x + ", hops=0",
		x + ", hops=10",
		x + ", cg=00000000",
		x + ", tw=192.0.2.1",
		x + ", tw=192.0.2.1:0",
		x + ", tw=[::ffff:192.0.2.1]:443",
		x + ", tw=[fe80::1%eth0]:443",
		x + ", tw=example.com:443",
		x + ", tw=0.0.0.0:443",
		x + ", tw=127.0.0.1:443",
		x + ", tw=[ff02::1]:443",
		x + ", v6p=::/64",
		x + ", v6p=fe80::/64",
		x + ", x=0000000000000080",
		x + ", pad=" + strings.Repeat("y", MaxRelayXHeader),
	} {
		if got := ParseRelayExtras(value); got != (RelayExtras{}) {
			t.Fatalf("accepted %q as %+v", value, got)
		}
	}
	if got := ParseRelayExtras(x + ", future=1"); !got.Present || got.Granted != NegSetOf(NegHop) {
		t.Fatalf("unknown item rejected: %+v", got)
	}
}

// TestParseRelayHeadersLimitsGrants checks the client side: Relay-X is read only next to a valid Cuven-Relay, only
// once, and never grants a position the client did not ask for.
func TestParseRelayHeadersLimitsGrants(t *testing.T) {
	client := ClientFeatures{Bits: NegSetOf(NegHop, NegPQR)}
	relay := RelayFeatures{TCP: true, Takeover: true, CoverLevel: 1}.Header()
	header := http.Header{}
	header.Set(RelayHeader, relay)
	header.Set(RelayXHeader, RelayExtras{Granted: NegSetOf(NegHop, NegCH, NegTCC), Hops: 2}.Header())
	f := ParseRelayHeaders(header, client)
	if !f.Present || !f.X.Present || f.X.Granted != NegSetOf(NegHop) || f.X.Hops != 0 {
		t.Fatalf("parsed %+v", f)
	}
	if !f.Granted(NegHop) || f.Granted(NegCH) || f.Granted(NegPQR) {
		t.Fatalf("grants %v", f.X.Granted)
	}
	// Items of positions the client never asked for are dropped with them.
	header.Set(RelayXHeader, RelayExtras{Granted: NegSetOf(NegCH, NegCMR), Hops: 2, CoverGrant: 5,
		HopPorts: PortRange{1, 2}}.Header())
	if f := ParseRelayHeaders(header, client); f.X.Hops != 0 || f.X.CoverGrant != 0 || !f.X.HopPorts.IsZero() {
		t.Fatalf("ungranted items kept: %+v", f.X)
	}
	// An old relay: no Relay-X, nothing granted.
	old := http.Header{}
	old.Set(RelayHeader, relay)
	if f := ParseRelayHeaders(old, client); !f.Present || f.X.Present || f.Granted(NegHop) {
		t.Fatalf("old relay parsed as %+v", f)
	}
	// Relay-X without Cuven-Relay, or twice, is not read.
	lone := http.Header{}
	lone.Set(RelayXHeader, header.Get(RelayXHeader))
	if f := ParseRelayHeaders(lone, client); f != (RelayFeatures{}) {
		t.Fatalf("lone Relay-X parsed as %+v", f)
	}
	twice := header.Clone()
	twice.Add(RelayXHeader, header.Get(RelayXHeader))
	if f := ParseRelayHeaders(twice, client); f.X.Present {
		t.Fatalf("repeated Relay-X parsed as %+v", f)
	}
	// An old client's view of the new relay's Cuven-Relay is unchanged: the new items never go in it.
	if f := ParseRelayFeatures(header.Get(RelayHeader)); f.X.Present || !f.Present || f != (RelayFeatures{Present: true,
		TCP: true, Takeover: true, CoverLevel: 1}) {
		t.Fatalf("Cuven-Relay parsed as %+v", f)
	}
}

func TestNegSet(t *testing.T) {
	s := NegSetOf(0, NegHop, NegPQR, 64, MaxNegBit)
	if s.Has(0) || !s.Has(NegHop) || !s.Has(NegPQR) || !s.Has(MaxNegBit) || s.Has(NegCH) || s.Has(64) {
		t.Fatalf("set %064b", uint64(s))
	}
	if s.String() != "pqr+hop+63" || NegSet(0).String() != "-" {
		t.Fatalf("names %q", s.String())
	}
	if got := s.Bits(); len(got) != 3 || got[0] != NegPQR || got[2] != MaxNegBit {
		t.Fatalf("bits %v", got)
	}
	if (NegSet(1)).Has(0) || NegSet(1).With(0) != 1 {
		t.Fatal("position 0")
	}
}

// TestRelayNegotiationGrants runs both carriers of a relay with an offer against negotiating, non-negotiating and
// old clients: Relay-X goes only to a negotiating client, holds only what it asked for and the relay offers, and
// Cuven-Relay stays what it was.
func TestRelayNegotiationGrants(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	var extrasCalls []NegSet
	var mu sync.Mutex
	neg := Negotiation{
		Offer: NegSetOf(NegHop, NegCH),
		Extras: func(granted NegSet) RelayExtras {
			mu.Lock()
			extrasCalls = append(extrasCalls, granted)
			mu.Unlock()
			return RelayExtras{Hops: 2, Granted: ^NegSet(0)} // Granted is overwritten by the hub.
		},
	}
	asking := ClientFeatures{SessionID: [SessionIDSize]byte{1}, CoverLevel: 1, Bits: NegSetOf(NegHop, NegPQR)}.Header()
	none := ClientFeatures{SessionID: [SessionIDSize]byte{2}, CoverLevel: 1}.Header()
	old := "v=1, sid=" + base64.RawURLEncoding.EncodeToString(make([]byte, SessionIDSize)) + ", cover=1"
	f := tcpStartRelay(t, RelayConfig{Key: key, Negotiation: neg}, HTTPS3Options{MaxCoverLevel: 2})
	for _, test := range []struct {
		name, features, wantX string
	}{
		{"asking", asking, RelayExtras{Granted: NegSetOf(NegHop)}.Header()},
		{"asking nothing", none, "v=1, x=0000000000000000"},
		{"old client", old, ""},
		{"invalid", "v=1, sid=bad, cover=2", ""},
	} {
		stream := f.dialTCP(t).open(t, key, test.features)
		_, response := tcpConnectUDP(t, newH3Client(t, f.h3().mustDial(t)), key, test.features)
		for carrier, h := range map[string]http.Header{"h2": stream.response.Header, "h3": response.Header} {
			if got := h.Get(RelayXHeader); got != test.wantX {
				t.Fatalf("%s over %s: Cuven-Relay-X %q, want %q", test.name, carrier, got, test.wantX)
			}
			wantRelay := "v=1, tcp=1, takeover=1, cover=1"
			if test.name == "invalid" {
				wantRelay = "v=1, tcp=1, takeover=1, cover=0"
			}
			if got := h.Get(RelayHeader); got != wantRelay {
				t.Fatalf("%s over %s: Cuven-Relay %q", test.name, carrier, got)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, granted := range extrasCalls {
		if granted != NegSetOf(NegHop) {
			t.Fatalf("Extras called with %v", granted)
		}
	}
	if len(extrasCalls) != 2 {
		t.Fatalf("Extras called %d times, want 2", len(extrasCalls))
	}
}

// TestRelayNegotiationDropsUngrantedItems: an extension's items for positions the session was not granted never
// reach the client.
func TestRelayNegotiationDropsUngrantedItems(t *testing.T) {
	got := ParseRelayExtras(relayExtrasHeader(Negotiation{Extras: func(NegSet) RelayExtras { return widestRelayExtras() }},
		NegSetOf(NegCH)))
	want := RelayExtras{Present: true, Granted: NegSetOf(NegCH), Hops: 9, Twin: widestRelayExtras().Twin}
	if got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestRelayConfigNegotiationChecks(t *testing.T) {
	cfg := RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: netip.MustParseAddrPort("127.0.0.1:51820"),
		Negotiation: Negotiation{Offer: 1}}
	if _, err := applyRelayDefaults(&cfg); err == nil {
		t.Fatal("offer with position 0 accepted")
	}
	cfg.Negotiation = Negotiation{Offer: NegSetOf(NegHop)}
	if _, err := newUDPRelay(nil, cfg); err == nil {
		t.Fatal("raw UDP relay accepted a negotiation")
	}
}

func FuzzParseClientFeatures(f *testing.F) {
	f.Add(ClientFeatures{Bits: NegSetOf(NegHop)}.Header())
	f.Add("v=1, sid=AAAAAAAAAAAAAAAAAAAAAA, cover=1")
	f.Fuzz(func(t *testing.T, value string) {
		parsed, ok := ParseClientFeatures(value)
		if !ok {
			return
		}
		if parsed.Bits.Has(0) || parsed.CoverLevel < 0 || parsed.CoverLevel > MaxCoverLevel {
			t.Fatalf("%q parsed as %+v", value, parsed)
		}
		again, ok := ParseClientFeatures(parsed.Header())
		parsed.Negotiates = true
		if !ok || again != parsed {
			t.Fatalf("%q → %+v → %+v", value, parsed, again)
		}
	})
}

func FuzzParseRelayExtras(f *testing.F) {
	f.Add(widestRelayExtras().Header())
	f.Add("v=1, x=0000000000000080, hr=1-2, hops=2")
	f.Fuzz(func(t *testing.T, value string) {
		e := ParseRelayExtras(value)
		if !e.Present {
			if e != (RelayExtras{}) {
				t.Fatalf("absent but %+v", e)
			}
			return
		}
		header := e.Header()
		if len(header) > MaxRelayXHeader {
			t.Fatalf("%+v formats to %d bytes", e, len(header))
		}
		if again := ParseRelayExtras(header); again != e {
			t.Fatalf("%q → %+v → %q → %+v", value, e, header, again)
		}
	})
}

// fullShaper pads every downstream envelope to the largest size it may have: a policy no default padding produces
// for a small frame, so the test can see which sessions it applies to.
type fullShaper struct{}

func (fullShaper) NewSession() SizePolicy { return fullPolicy{} }

type fullPolicy struct{}

func (fullPolicy) TargetSize(_ Direction, _ Kind, _, maxWire int) int { return maxWire }

// TestShapeGrant: a relay with a shaper grants shp only to a client that asked for it, and shapes only that
// session; a relay without one grants nothing (new client × old relay, old client × new relay, new × new).
func TestShapeGrant(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	asking := ClientFeatures{SessionID: [SessionIDSize]byte{1}, Bits: NegSetOf(NegShp)}.Header()
	notAsking := ClientFeatures{SessionID: [SessionIDSize]byte{2}}.Header()
	old := "v=1, sid=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, SessionIDSize)) + ", cover=0"
	downstreamSize := func(f *tcpRelayFixture, features string) (int, string) {
		stream := f.dialTCP(t).open(t, key, features)
		stream.send(t, Data, wireGuardData(1))
		_, peer := read(t, f.upstream)
		write(t, f.upstream, peer, wireGuardData(2))
		select {
		case envelope := <-stream.received:
			return len(envelope), stream.response.Header.Get(RelayXHeader)
		case <-time.After(3 * time.Second):
			t.Fatal("no downstream envelope")
		}
		return 0, ""
	}
	// Without a shaper (an old relay, or -shape off): nothing granted, default padding.
	SetRelayShaper(nil, 0)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	if size, x := downstreamSize(f, asking); size == MaxDatagramSize || ParseRelayExtras(x).Granted.Has(NegShp) {
		t.Fatalf("no shaper: size %d, Relay-X %q", size, x)
	}
	SetRelayShaper(fullShaper{}, 0)
	defer SetRelayShaper(nil, 0)
	// -shape installs the shaper and offers shp through the flag registry.
	f = tcpStartRelay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: NegSetOf(NegShp)}}, HTTPS3Options{})
	if size, x := downstreamSize(f, asking); size != MaxDatagramSize || !ParseRelayExtras(x).Granted.Has(NegShp) {
		t.Fatalf("asking client: size %d, Relay-X %q", size, x)
	}
	for name, features := range map[string]string{"not asking": notAsking, "old client": old} {
		if size, x := downstreamSize(f, features); size == MaxDatagramSize || ParseRelayExtras(x).Granted.Has(NegShp) {
			t.Fatalf("%s: size %d, Relay-X %q", name, size, x)
		}
	}
}

// TestRelayAlternatesItem: ae carries at most MaxRelayAlternates valid, distinct alternates; any bad entry voids the
// whole header; it is dropped unless alt is granted; formatting skips invalid and repeated entries.
func TestRelayAlternatesItem(t *testing.T) {
	enc := func(entries ...string) string {
		var raw []byte
		for _, e := range entries {
			a := netip.MustParseAddrPort(e)
			addr := a.Addr().As16()
			raw = append(raw, addr[:]...)
			raw = binary.BigEndian.AppendUint16(raw, a.Port())
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	for name, v := range map[string]string{
		"empty":       "",
		"five":        enc("192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1", "192.0.2.4:1", "192.0.2.5:1"),
		"repeat":      enc("192.0.2.1:443", "192.0.2.1:443"),
		"port zero":   enc("192.0.2.1:0"),
		"unspecified": enc("0.0.0.0:443"),
		"multicast":   enc("[ff02::1]:443"),
		"link-local":  enc("[fe80::1]:443"),
		"short":       enc("192.0.2.1:443")[:10],
		"padded":      enc("192.0.2.1:443") + "=",
	} {
		if got := ParseRelayExtras("v=1, x=" + formatNegSet(NegSetOf(NegAlt)) + ", ae=" + v); got.Present {
			t.Errorf("%s: ae accepted: %+v", name, got)
		}
	}
	e := RelayExtras{Present: true, Granted: NegSetOf(NegAlt), Alternates: [MaxRelayAlternates]netip.AddrPort{
		netip.MustParseAddrPort("0.0.0.0:443"), netip.MustParseAddrPort("192.0.2.9:443"),
		netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("127.0.0.2:443")}}
	got := ParseRelayExtras(e.Header())
	if want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("127.0.0.2:443")}; !slices.Equal(got.AlternateList(), want) {
		t.Fatalf("alternates %v, want %v", got.AlternateList(), want)
	}
	header := http.Header{}
	header.Set(RelayHeader, RelayFeatures{}.Header())
	header.Set(RelayXHeader, e.Header())
	if f := ParseRelayHeaders(header, ClientFeatures{Bits: NegSetOf(NegFEC)}); len(f.X.AlternateList()) != 0 {
		t.Fatal("alternates kept for a client that did not ask for alt")
	}
	if f := ParseRelayHeaders(header, ClientFeatures{Bits: NegSetOf(NegAlt)}); len(f.X.AlternateList()) != 2 {
		t.Fatal("alternates dropped for a client that asked for alt")
	}
}
