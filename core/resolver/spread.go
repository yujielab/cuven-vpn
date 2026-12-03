package resolver

import "crypto/sha256"

// 分散解析 (DESIGN13 §3.13, 实验性): queries are spread over the DNS providers the user enabled, each registrable
// domain always to the same one, by SHA-256(registrable domain) mod k: fixed, unkeyed, nothing stored, so over any
// number of sessions each provider sees about 1/k of the sites (a session-keyed hash would let every provider see
// nearly everything over many sessions, DESIGN13 §0 "dropped"). Off in 高安全模式.
//
// The registrable domain is found on the name slot's bytes, never as a Go string (I8): the last two labels, or three
// when the second-level label is one of the generic labels countries put under their code (co.uk, com.cn, gov.au …).
// It is an approximation of the Public Suffix List. It groups hosted subdomains (user.github.io with
// other.github.io) onto one provider, which costs nothing in privacy; it can split a site whose own name is one of
// the generic labels under a two-letter TLD (nic.in, gov.uk itself): each of its hosts then counts as its own site.

var secondLevel = map[string]struct{}{
	"co": {}, "com": {}, "net": {}, "org": {}, "gov": {}, "edu": {}, "ac": {}, "or": {}, "ne": {}, "go": {},
	"gob": {}, "mil": {}, "nic": {}, "ltd": {}, "plc": {}, "sch": {}, "nhs": {}, "police": {}, "info": {}, "biz": {},
	"gen": {}, "firm": {}, "ind": {}, "res": {}, "nom": {}, "idv": {}, "lg": {}, "ed": {}, "gr": {},
}

// registrable returns the trailing labels of name that form its registrable domain (an approximation, see above).
func registrable(name []byte) []byte {
	dots := [3]int{-1, -1, -1} // positions of the last three dots, nearest first
	n := 0
	for i := len(name) - 1; i >= 0 && n < 3; i-- {
		if name[i] == '.' {
			dots[n] = i
			n++
		}
	}
	if n == 0 {
		return name
	}
	tld := name[dots[0]+1:]
	start := dots[1] + 1 // two labels
	if n >= 2 && len(tld) == 2 {
		if _, generic := secondLevel[string(name[dots[1]+1:dots[0]])]; generic {
			start = dots[2] + 1 // three labels: example.co.uk
		}
	} else if n == 1 {
		start = 0
	}
	return name[start:]
}

// shardOf returns the provider index of name among k.
func shardOf(name []byte, k int) int {
	if k <= 1 {
		return 0
	}
	sum := sha256.Sum256(registrable(name))
	v := uint64(sum[0])<<56 | uint64(sum[1])<<48 | uint64(sum[2])<<40 | uint64(sum[3])<<32 |
		uint64(sum[4])<<24 | uint64(sum[5])<<16 | uint64(sum[6])<<8 | uint64(sum[7])
	return int(v % uint64(k))
}
