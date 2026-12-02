package cuventransport

import (
	"encoding/base64"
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

// TestNegBitNames checks the assigned positions of core/REGISTRY.md: unique names, bit 0 and 14 to 63 unassigned.
func TestNegBitNames(t *testing.T) {
	seen := map[string]NegBit{}
	for b := NegBit(0); b <= MaxNegBit; b++ {
		name := b.String()
		if (b == 0 || b > NegRel) != (name == "") {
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
	if len(seen) != 13 || NegBit(MaxNegBit+1).String() != "" {
		t.Fatalf("assigned bits: %v", seen)
	}
}
