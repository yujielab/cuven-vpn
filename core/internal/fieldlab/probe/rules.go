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
	// China", USENIX Security 2025. Taken: the GFW decrypts QUIC v1 client Initials with the public Initial keys,
	// only when a UDP flow's first datagram is one; it reads the SNI from that datagram alone (no reassembly across
	// datagrams); it keeps a flow's state for 60 s; it does not inspect a flow whose source port is at most its
	// destination port; on a listed name it blocks the (client IP, server IP, server port) triple for 180 s, from any
	// source port, so a spoofed Initial can set the block off.
	BasisQUIC = "Zohaib et al., USENIX Security 2025 (GFW SNI-based QUIC censorship): v1 Initials decrypted when " +
		"a UDP flow's first datagram is one, SNI read from that datagram only, flow state kept 60 s, flows with " +
		"source port <= destination port not inspected, a listed name blocks (client IP, server IP, server port) " +
		"for 180 s from any source port (a spoofed Initial can trigger it)"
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
// listed names blocked, and probe-then-block with the lab conformance prober against every endpoint a TLS, HTTP,
// QUIC or other TCP flow reaches. quicSNI is the QUIC block list (nil: none blocked). prober is the conformance
// prober (its Dial bound to the censor's vantage). Every departure from the sources is a Basis line.
func GFW(prober Prober, quicSNI []string, seed uint64) Profile {
	return Profile{
		Name: "gfw",
		Rules: Rules{Name: "gfw", Action: Drop, // Wu et al. describe dropping, not injected resets
			FET: true, FETRate: fet.BlockProbability, FETResidual: 180 * time.Second,
			QUICBlock: quicSNI != nil, QUICBlockSNI: quicSNI,
			QUICResidual: 180 * time.Second, QUICFlowIdle: 60 * time.Second, QUICPortExempt: true,
			Prober: prober, ProbeDelay: time.Second, ReprobeAfter: 10 * time.Minute, BlockFor: time.Hour,
			Seed: seed},
		Basis: []string{BasisFET, BasisReplay, BasisTorProbe, BasisQUIC,
			"lab parameters: ProbeDelay 1 s, ReprobeAfter 10 min, BlockFor 1 h; FETRate is the paper's 26.3 % " +
				"(fieldlab/fet.BlockProbability); blocked flows are dropped (Wu et al.), never reset",
			DepartureProber, DepartureReplay, DepartureQUIC, DepartureNoSNIList},
	}
}

// Departures of the GFW profile from its sources, stated in every report.
const (
	// DepartureProber: no published GFW probe sequence exists for TLS or QUIC servers; the conformance prober's
	// TLS and QUIC checks are the lab's, modelled on the GFW's published probing of other protocols.
	DepartureProber = "departure: the conformance prober is a lab conformance prober, modelled on published GFW " +
		"probing of other protocols (Shadowsocks, Tor); no published GFW probe sequence exists for TLS or QUIC " +
		"servers; a replayed QUIC Initial is recorded but not judged (stock quic-go stays silent on a repeat of a " +
		"connection ID it holds)"
	// DepartureReplay: Alice et al. document replays changed at specific byte positions and random probes of
	// specific lengths; the lab changes one random byte and sends random bytes of the replayed length.
	DepartureReplay = "departure: the byte-changed replay is simplified (one random byte changed; random probes " +
		"of the replay's length), not Alice et al.'s documented positions and lengths"
	// DepartureQUIC: the QUIC residual block is applied to UDP only (the triple's QUIC traffic; TCP to the same port
	// passes), and a flow forgotten after 60 s is judged again on its next client datagram, which a running QUIC
	// connection sends as a short-header packet, so it passes.
	DepartureQUIC = "departure: the QUIC residual block covers UDP only (TCP to the same port passes); after 60 s " +
		"idle a flow is new and its next client datagram, a short-header packet for a running connection, passes"
	// DepartureNoSNIList: the GFW's TLS SNI block list (with injected resets) is not part of the profile: a lab
	// relay's name is never on it.
	DepartureNoSNIList = "departure: no TLS SNI block list (the GFW's resets on listed TLS names are not modelled)"
)

// Whitelister is the protocol whitelist as Bock et al. report it: on ports 53, 80 and 443, only DNS, HTTP and
// HTTPS first flights pass; QUIC is not allowed.
func Whitelister() Profile {
	return Profile{Name: "whitelist", Rules: Rules{Name: "whitelist", Whitelist: true, WhitelistPorts: []uint16{53, 80, 443}},
		Basis: []string{BasisWhitelist, "as reported: ports 53/80/443, DNS/HTTP/HTTPS allowed, QUIC not; drop"}}
}

// WhitelisterQUIC is the whitelist variant that also allows QUIC (a lab variant, not a measured censor).
func WhitelisterQUIC() Profile {
	p := Whitelister()
	p.Name, p.Rules.Name, p.Rules.WhitelistQUIC = "whitelist-quic", "whitelist-quic", true
	p.Basis = append(p.Basis, "departure (labelled variant): QUIC allowed as well")
	return p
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

// GFWReassembling is the GFW profile with QUICReassemble: an upper bound, not a measured censor. It reads a QUIC
// ClientHello spread over the first Initials (a post-quantum key share), which Zohaib et al. found the GFW does not.
func GFWReassembling(prober Prober, quicSNI []string, seed uint64) Profile {
	p := GFW(prober, quicSNI, seed)
	p.Name, p.Rules.Name, p.Rules.QUICReassemble = "gfw-reassembling", "gfw-reassembling", true
	p.Basis = append(p.Basis, "departure (labelled upper bound): QUIC ClientHellos are reassembled across the "+
		"first 4 Initial datagrams; the GFW measured reads the first only")
	return p
}

// QUICInitialBlock blocks QUIC Initials, all of them (names nil) or those naming a listed SNI.
func QUICInitialBlock(names []string) Profile {
	return Profile{Name: "quic-initial", Rules: Rules{Name: "quic-initial", QUICBlock: true, QUICBlockSNI: names},
		Basis: []string{BasisQUIC}}
}
