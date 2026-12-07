//go:build fieldlab

// Package fet is DESIGN18 §2.2's fully-encrypted-traffic cell: the blocking rule that Wu et al. inferred for the
// Great Firewall of China ("How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic", USENIX
// Security 2023, https://gfw.report/publications/usenixsecurity23/en/), written from the paper's text and applied to
// the first client data packet of each protocol in the field lab.
//
// 依据公开论文实现的规则，不代表实际审查系统: this is the rule as the paper states it, not the censor. The paper says
// itself that the order of the rules is unknown and that they may not be exhaustive (§4). Ex1's bounds are inclusive
// as in Algorithm 1; Figure 1(d) and §8.2 say strict, so only ratios of exactly 3.4 or 4.6 bits per byte differ.
//
// The package is lab tooling behind the build tag fieldlab, never linked into the app or the Network Extension. Its
// inputs are first packets of lab-generated connections between lab processes, never captures of anyone's traffic.
package fet

import (
	"bytes"
	"math/bits"
)

// Label is the caption every output of this package carries.
const Label = "依据公开论文实现的规则，不代表实际审查系统"

// BlockProbability is the share of connections the censor blocks once the rule flags them: the paper's geometric
// fit, p = 26.3 % (§6.3, "Estimating the blocking rate", Figure 5). A parameter of Report, not of the rule.
const BlockProbability = 0.263

// Transport is the first packet's transport.
type Transport uint8

const (
	TCP Transport = iota + 1
	UDP
)

// Exemption names a rule of the paper's Algorithm 1 (§4) that lets a connection through.
type Exemption uint8

const (
	// Ex1: popcount(pkt)/len(pkt) ≤ 3.4 or ≥ 4.6 (§4.1, "Entropy Exemption (Ex1)"; Algorithm 1 writes both bounds
	// inclusive).
	Ex1 Exemption = 1 << iota
	// Ex2: the first six (or more) bytes of pkt are in [0x20, 0x7e] (§4.2, "First six bytes are printable (Ex2)").
	Ex2
	// Ex3: more than 50 % of pkt's bytes are in [0x20, 0x7e] (§4.2, "Half of the first packet are printable (Ex3)").
	Ex3
	// Ex4: more than 20 contiguous bytes of pkt are in [0x20, 0x7e] (§4.2, "More than 20 contiguous bytes are
	// printable (Ex4)").
	Ex4
	// Ex5TLS: the first three bytes match [\x16-\x17]\x03[\x00-\x09] (§4.3, "Common Protocols Exemption (Ex5)",
	// TLS; 0x17 is the Application Data prefix found in §7.2).
	Ex5TLS
	// Ex5HTTP: pkt starts with "GET ", "PUT ", "POST " or "HEAD ", the verb in any case (§4.3, HTTP).
	Ex5HTTP
	// NotTCP: the system is limited to TCP; a UDP datagram cannot trigger it (§4.4, "UDP traffic is not
	// affected").
	NotTCP
	// Empty: no data packet, so nothing to judge (Algorithm 1 judges "the first TCP payload sent by the client").
	Empty
)

// order is the paper's listing order, used to name the one exemption that "saved" a connection; the paper cannot
// tell which the censor checks first (§4), so Verdict keeps every one that holds.
var order = []Exemption{NotTCP, Empty, Ex1, Ex2, Ex3, Ex4, Ex5TLS, Ex5HTTP}

// String returns the exemption's name as in the paper.
func (e Exemption) String() string {
	switch e {
	case Ex1:
		return "Ex1 popcount"
	case Ex2:
		return "Ex2 first six printable"
	case Ex3:
		return "Ex3 over half printable"
	case Ex4:
		return "Ex4 over 20 contiguous printable"
	case Ex5TLS:
		return "Ex5 TLS"
	case Ex5HTTP:
		return "Ex5 HTTP"
	case NotTCP:
		return "UDP (TCP only)"
	case Empty:
		return "no payload"
	}
	return "none"
}

// Verdict is the rule's decision on one first packet.
type Verdict struct {
	// Flagged: no exemption holds, so the censor blocks the connection with probability BlockProbability.
	Flagged bool
	// Holds is every exemption that holds; First is the first of them in the paper's order (0 when Flagged).
	Holds Exemption
	First Exemption
	// Hypothetical is the verdict on the payload alone, ignoring NotTCP: the TCP rule applied unchanged to a UDP
	// payload. Not in the paper: Appendix A only calls UDP a stopgap the censor could extend ("the censor can enable
	// their censorship for UDP"), which motivates the question, not these rules on UDP. Applied unchanged they flag
	// every QUIC Initial, browsers' included.
	Hypothetical bool
}

// Judge applies Algorithm 1 (§4) to the first data packet a client sent on a connection: "Allow a connection if the
// first TCP payload (pkt) sent by the client satisfies any of the following exemptions ... Block if none of the above
// hold." Only that one packet counts: the censor does not reassemble (§4.5, "The GFW only examines the first data
// packets").
func Judge(t Transport, pkt []byte) Verdict {
	var holds Exemption
	if t != TCP {
		holds |= NotTCP
	}
	if len(pkt) == 0 {
		holds |= Empty
	} else {
		holds |= payloadExemptions(pkt)
	}
	v := Verdict{Holds: holds, Flagged: holds == 0, Hypothetical: holds&^NotTCP == 0}
	for _, e := range order {
		if holds&e != 0 {
			v.First = e
			break
		}
	}
	return v
}

func payloadExemptions(pkt []byte) Exemption {
	var holds Exemption
	// Ex1 (§4.1): bits set per byte ≤ 3.4 or ≥ 4.6, in integers: 10·popcount ≤ 34·len or ≥ 46·len.
	pop := 0
	for _, b := range pkt {
		pop += bits.OnesCount8(b)
	}
	if 10*pop <= 34*len(pkt) || 10*pop >= 46*len(pkt) {
		holds |= Ex1
	}
	// Ex2–Ex4 (§4.2): printable ASCII is 0x20–0x7e.
	printable, run, longest := 0, 0, 0
	for _, b := range pkt {
		if isPrintable(b) {
			printable++
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	if len(pkt) >= 6 && allPrintable(pkt[:6]) {
		holds |= Ex2
	}
	if 2*printable > len(pkt) { // more than 50 %; exactly half is blocked ("less than or equal to half", §4.2)
		holds |= Ex3
	}
	if longest > 20 {
		holds |= Ex4
	}
	// Ex5 (§4.3).
	if len(pkt) >= 3 && (pkt[0] == 0x16 || pkt[0] == 0x17) && pkt[1] == 0x03 && pkt[2] <= 0x09 {
		holds |= Ex5TLS
	}
	for _, verb := range [][]byte{[]byte("GET "), []byte("PUT "), []byte("POST "), []byte("HEAD ")} {
		if len(pkt) >= len(verb) && bytes.EqualFold(pkt[:len(verb)], verb) {
			holds |= Ex5HTTP
			break
		}
	}
	return holds
}

func isPrintable(b byte) bool { return b >= 0x20 && b <= 0x7e }

func allPrintable(p []byte) bool {
	for _, b := range p {
		if !isPrintable(b) {
			return false
		}
	}
	return true
}
