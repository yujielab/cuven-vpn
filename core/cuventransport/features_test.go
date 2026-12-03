package cuventransport

import (
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestFeatureHeadersRoundTrip(t *testing.T) {
	var sid [SessionIDSize]byte
	for i := range sid {
		sid[i] = byte(0xf0 + i)
	}
	for level := range MaxCoverLevel + 1 {
		client := ClientFeatures{SessionID: sid, CoverLevel: level}
		value := client.Header()
		// Fixed length at every level, so the request size reveals nothing.
		if len(value) != 40 {
			t.Fatalf("level %d: %q has %d characters, want 40", level, value, len(value))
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
	if got, _ := ParseClientFeatures(ClientFeatures{CoverLevel: 7}.Header()); got.CoverLevel != MaxCoverLevel {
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
	if want := []string{"Present", "TCP", "Takeover", "CoverLevel", "Speed"}; !slices.Equal(fields, want) {
		t.Fatalf("RelayFeatures fields %v, want %v", fields, want)
	}
	if RelayHeader != "Cuven-Relay" {
		t.Fatalf("RelayHeader = %q", RelayHeader)
	}
}

// TestNegBitNames checks the assigned positions of core/REGISTRY.md: unique names, bit 0 and 15 to 63 unassigned.
func TestNegBitNames(t *testing.T) {
	seen := map[string]NegBit{}
	for b := NegBit(0); b <= MaxNegBit; b++ {
		name := b.String()
		if (b == 0 || b > NegBB3) != (name == "") {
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
	if len(seen) != 14 || NegBit(MaxNegBit+1).String() != "" {
		t.Fatalf("assigned bits: %v", seen)
	}
}
