package cuventransport

import (
	"encoding/base64"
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
	// level: "v=1, sid=<22 base64url characters>, cover=<0|1|2>".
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
	// maxFeatureHeader bounds the header values the parsers accept.
	maxFeatureHeader = 256
)

// ClientFeatures is the value of ClientHeader.
type ClientFeatures struct {
	// SessionID identifies one device configuration. An authorized carrier
	// replaces an older one with the same identifier and key (session
	// takeover). All zero means none.
	SessionID [SessionIDSize]byte
	// CoverLevel is the obfuscation level the client asks the relay for,
	// from 0 to MaxCoverLevel.
	CoverLevel int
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
}

// Header formats f. Levels outside [0, MaxCoverLevel] are clamped.
func (f ClientFeatures) Header() string {
	return "v=1, sid=" + base64.RawURLEncoding.EncodeToString(f.SessionID[:]) +
		", cover=" + strconv.Itoa(clampCoverLevel(f.CoverLevel))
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

// featureItems splits "key=value, key=value". It fails when the value is too
// long, an item has no '=' or an empty key, a key repeats, or the version is
// not 1. Keys the caller does not read are ignored, so later versions can add
// items.
func featureItems(value string) (map[string]string, bool) {
	if value == "" || len(value) > maxFeatureHeader {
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
