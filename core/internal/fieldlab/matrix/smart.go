//go:build fieldlab && advlab && linux

package matrix

import (
	"encoding/json"
	"strings"

	"github.com/yujielab/cuven-vpn/core/mobile"
)

// 智能模式 rows (smart:1). The app's 智能 profile (ios/Shared/VPNProfile.swift, ios/Tunnel/PacketTunnelProvider.swift)
// does to the engine:
//   - SetSolomonMode("smart") (mobile/solomon_mode.go): relay-blind (no TCP 加速, UDP 加速 or what rides on them),
//     智能's carrier engine (mobile/smart.go startSmart) and 自动's controller on, every other default the core does
//     not exclude for 智能 (smartExclusions), plain DNS refused and inbound filtered. smart:1 is Smart without
//     HighSecurity: the mode, not highSecurity, makes it 智能;
//   - HTTPS/3 always (the harness's StartWireGuard always passes https3);
//   - ExperimentalSet's conditions are "cuven,https3,smart" (no "high": profile.highSecurity is false), so rows that
//     exclude 智能 stay off and rows that exclude only 高安全 stay on, exactly as the app's call;
//   - SetSmartCarrier is on (the engine's default; the harness calls it);
//   - the profile's obfuscation, transport preference and 流量整形 (experimentalShaping, 智能 only) go through as the
//     row's obf:, transport: and shaping: keys.
//
// What the lab cannot reproduce, because it lives in the app and the iOS system, not the engine: encrypted DNS (the
// profile's DoH/DoT resolver: the lab's DNS goes through the tunnel's resolver as 标准's does), the system routing
// (includeAllNetworks, includeSystemServices, excludeLocalNetworks, enforceRoutes), the tracker shield's "smart" list
// (ShieldStart.configJSON) and the profile's host rule (智能 needs an IP address). None of them changes the tunnel's
// carrier, its controllers or the bytes on the wire for the lab's flows.

// smartRow reports whether a row's keys hold smart:1 (a later smart:0 wins).
func smartRow(kv string) bool {
	on := false
	for _, f := range strings.Split(kv, ",") {
		if k, v, _ := strings.Cut(strings.TrimSpace(f), ":"); k == "smart" {
			on = v != "0"
		}
	}
	return on
}

// smartRefusedSwitches are env: and relay: keys whose feature 智能 never gets (TCP 加速, UDP 加速 and what rides on
// them): a 智能 row leaves them out rather than carry a switch that does nothing, or one the relay would apply to a
// feature the session cannot be granted.
var smartRefusedSwitches = map[string]string{
	"env:CUVEN_R18_UDPTERM":              "UDP 加速 is 标准 only",
	"env:CUVEN_R18_UDPFEC":               "UDP 加速's loss repair rides UDP 加速",
	"env:CUVEN_SPECULATIVE":              "the speculative first flight needs TCP 加速",
	"env:CUVEN_SPECULATIVE_GRANTED":      "the speculative first flight needs TCP 加速",
	"env:CUVEN_TERM_WATCH":               "TCP 加速's stall watch",
	"relay:-udp-termination":             "UDP 加速 is 标准 only",
	"relay:-udp-termination-fec":         "UDP 加速's loss repair rides UDP 加速",
	"relay:-tcp-termination-speculative": "the speculative first flight needs TCP 加速",
	"relay:-tcp-termination-readahead":   "a TCP 加速 relay setting",
	"exp:tcp-term":                       "TCP 加速 excludes 智能",
	"exp:udp-term":                       "UDP 加速 excludes 智能",
}

// smartConditions are the app's ExperimentalSet conditions for a Cuven Solomon 智能 profile.
const smartConditions = "cuven,https3,smart"

// SmartRefuses returns why a 智能 row leaves out the key k:v, or "" when it keeps it: a switch of a feature 智能
// never gets (smartRefusedSwitches), or an exp: id whose 实验性功能 row the app's 智能 conditions do not meet.
func SmartRefuses(k, v string) string {
	name := k + ":" + v
	if k == "env" || k == "relay" {
		name, _, _ = strings.Cut(name, "=")
	}
	if why := smartRefusedSwitches[name]; why != "" {
		return why
	}
	if k != "exp" || strings.HasPrefix(v, "no-") {
		return ""
	}
	met := map[string]bool{}
	for _, c := range strings.Split(smartConditions, ",") {
		met[c] = true
	}
	var rows []struct {
		ID       string   `json:"id"`
		Requires []string `json:"requires"`
		// The row's exclusions under SetSolomonMode, which the harness calls.
		Excludes []string `json:"modeExcludes"`
	}
	if json.Unmarshal([]byte(mobile.ExperimentalList()), &rows) != nil {
		return ""
	}
	for _, r := range rows {
		if v != r.ID && !strings.HasPrefix(v, r.ID+"-") {
			continue
		}
		for _, need := range r.Requires {
			if !met[need] {
				return "its 实验性功能 row needs " + need
			}
		}
		for _, not := range r.Excludes {
			if met[not] {
				return "its 实验性功能 row excludes " + not
			}
		}
	}
	return ""
}
