//go:build fieldlab && advlab

package probe

import (
	"net/netip"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/fet"
	"time"
)

// Profile is a named censor: its rules and the published basis of each, for the report. Every figure a profile
// uses either comes from the cited measurement or is marked a lab parameter.
type Profile struct {
	Name  string
	Rules Rules
	Basis []string
}

// The bases, cited once. Each is a published measurement study or a public report; what the lab takes from it is
// said beside it, and anything not measured there is a lab parameter.
const (
	// BasisFET: Wu et al., "How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic", USENIX
	// Security 2023. Taken: the five exemptions on the first client payload
	// (classify.go, fullyEncrypted), blocking applied to a fraction of matching connections, and residual blocking of
	// the (client IP, server IP, server port) triple for 180 s. The rule itself is fieldlab/fet's implementation of
	// the paper's Algorithm 1 (on dev, reviewed); FETRate is its 26.3 % fit.
	BasisFET = "Wu et al., USENIX Security 2023 (GFW fully encrypted traffic): exemptions Ex1–Ex5, probabilistic " +
		"blocking, 180 s residual block on (client IP, server IP, port)"
	// BasisReplay: Alice, Wu, et al. ("GFW Report"), "How China Detects and Blocks Shadowsocks", ACM IMC 2020. Taken:
	// the GFW's active probers replay a connection's first payload, identically and with bytes changed, and send
	// random probes; a server whose reactions give it away is blocked afterwards. The prober's timing (delays from
	// seconds to minutes) and the block duration are lab parameters (ProbeDelay, BlockFor).
	BasisReplay = "Alice et al., IMC 2020 (how China detects and blocks Shadowsocks): identical and byte-changed " +
		"replays and random probes from the GFW's probers, blocking after a revealing reaction"
	// BasisTorProbe: Ensafi et al., "Examining How the Great Firewall Discovers Hidden Circumvention Servers", ACM
	// IMC 2015. Taken: probe-then-block as a two-step process (passive suspicion,
	// then an active probe that speaks the suspected protocol, then a block of the server endpoint).
	BasisTorProbe = "Ensafi et al., IMC 2015 (GFW active probing of Tor bridges): suspicion, a probe in the " +
		"suspected protocol, then a block of the server endpoint"
	// BasisQUIC: Zohaib et al., "Exposing and Circumventing SNI-based QUIC Censorship of the Great Firewall of
	// China", USENIX Security 2025. Taken: the GFW decrypts QUIC v1 client Initials with the public
	// Initial keys, reads the SNI from the first datagram, and blocks flows to names on its list.
	BasisQUIC = "Zohaib et al., USENIX Security 2025 (GFW SNI-based QUIC censorship): Initials decrypted, SNI " +
		"read from the first datagram, listed names blocked"
	// BasisWhitelist: Bock et al., "Detecting and Evading Censorship-in-Depth: A Case Study of Iran's Protocol
	// Whitelister", USENIX FOCI 2020. Taken: on the ports it covers, a flow whose first bytes do not
	// match an allowed protocol (DNS, HTTP, HTTPS) is censored. Ports and the protocol set here are lab parameters.
	BasisWhitelist = "Bock et al., FOCI 2020 (Iran's protocol whitelister): flows whose first bytes match no " +
		"allowed protocol are censored"
	// BasisAllowList: SNI allow lists ("whitelist mode" shutdowns) are reported from several networks, each with its
	// own list; there is no single measurement of one. The name-to-IP check models a censor that also resolves the
	// name. Both are lab models, not a measured censor.
	BasisAllowList = "lab model: SNI allow list (reported whitelist-mode shutdowns), optional name-to-IP check"
	// BasisByteBudget: public reports (net4people/bbs, 2024) describe Russian TSPU boxes freezing TLS connections to
	// some foreign hosting networks after roughly 15–20 KB from the server. Community reports, not a peer-reviewed
	// measurement; the budget is a lab parameter.
	BasisByteBudget = "community reports (net4people/bbs, 2024) of TSPU freezing TLS flows after about 15–20 KB " +
		"from the server; unverified, lab parameter"
)

// GFW is the lab's model of the GFW's published behaviour: fully encrypted traffic blocked passively, QUIC flows to
// listed names blocked, and probe-then-block with conformance probes against every endpoint a TLS, HTTP, QUIC or
// other TCP flow reaches. quicSNI is the QUIC block list (nil: none blocked). prober is the conformance prober (its
// Dial bound to the censor's vantage).
func GFW(prober Prober, quicSNI []string, seed uint64) Profile {
	return Profile{
		Name: "gfw",
		Rules: Rules{Name: "gfw", Action: Reset,
			FET: true, FETRate: fet.BlockProbability, FETResidual: 180 * time.Second,
			QUICBlock: quicSNI != nil, QUICBlockSNI: quicSNI,
			Prober: prober, ProbeDelay: time.Second, ReprobeAfter: 10 * time.Minute, BlockFor: time.Hour,
			Seed: seed},
		Basis: []string{BasisFET, BasisReplay, BasisTorProbe, BasisQUIC,
			"lab parameters: ProbeDelay 1 s, ReprobeAfter 10 min, BlockFor 1 h, Action reset; FETRate is the " +
				"paper's 26.3 % (fieldlab/fet.BlockProbability)"},
	}
}

// Whitelister is the protocol whitelist alone.
func Whitelister() Profile {
	return Profile{Name: "whitelist", Rules: Rules{Name: "whitelist", Whitelist: true},
		Basis: []string{BasisWhitelist, "lab parameters: every port, TLS/HTTP/QUIC allowed, drop"}}
}

// AllowList is an SNI allow list, with the name-to-IP check when resolve is not nil.
func AllowList(names []string, resolve map[string][]netip.Addr) Profile {
	return Profile{Name: "sni-allow", Rules: Rules{Name: "sni-allow", SNIAllow: names, SNIResolve: resolve},
		Basis: []string{BasisAllowList}}
}

// ByteBudget blocks TCP flows after budget bytes from the server.
func ByteBudget(budget int) Profile {
	return Profile{Name: "byte-budget", Rules: Rules{Name: "byte-budget", ByteBudget: budget},
		Basis: []string{BasisByteBudget}}
}

// QUICInitialBlock blocks QUIC Initials, all of them (names nil) or those naming a listed SNI.
func QUICInitialBlock(names []string) Profile {
	return Profile{Name: "quic-initial", Rules: Rules{Name: "quic-initial", QUICBlock: true, QUICBlockSNI: names},
		Basis: []string{BasisQUIC}}
}
