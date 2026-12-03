package resolver

// Names answered on the device, never sent upstream (DESIGN13 §3.4 "local answers"): special-use names (RFC 6761,
// RFC 8375), the reverse zones of addresses that are never public (RFC 6303, RFC 7793, and the benchmarking range
// 198.18.0.0/15 that holds the resolver's and the exemption pool's addresses), and resolver.arpa (RFC 9462) when the
// upstream is encrypted. Sending them upstream would only tell the provider about the device's networks.

type localKind uint8

const (
	localNone localKind = iota
	// localLoopback: localhost answers with the loopback address of the asked family, else no data.
	localLoopback
	// localNXDomain: the name does not exist anywhere a query could reach.
	localNXDomain
	// localResolverArpa: RFC 9462 discovery names; no designated resolver to offer, so no data (only with an
	// encrypted upstream: with a plain one this would suppress an upgrade, DESIGN13 C-c).
	localResolverArpa
)

// localZones maps a zone to its kind; a name matches a zone it equals or ends in after a dot.
var localZones = func() map[string]localKind {
	z := map[string]localKind{
		"localhost":            localLoopback,
		"invalid":              localNXDomain,
		"home.arpa":            localNXDomain,
		"resolver.arpa":        localResolverArpa,
		"10.in-addr.arpa":      localNXDomain,
		"127.in-addr.arpa":     localNXDomain,
		"0.in-addr.arpa":       localNXDomain,
		"254.169.in-addr.arpa": localNXDomain,
		"168.192.in-addr.arpa": localNXDomain,
		"18.198.in-addr.arpa":  localNXDomain,
		"19.198.in-addr.arpa":  localNXDomain,
		"c.f.ip6.arpa":         localNXDomain,
		"d.f.ip6.arpa":         localNXDomain,
		"8.e.f.ip6.arpa":       localNXDomain,
		"9.e.f.ip6.arpa":       localNXDomain,
		"a.e.f.ip6.arpa":       localNXDomain,
		"b.e.f.ip6.arpa":       localNXDomain,
	}
	for i := 16; i <= 31; i++ {
		z[itoa(i)+".172.in-addr.arpa"] = localNXDomain
	}
	for i := 64; i <= 127; i++ {
		z[itoa(i)+".100.in-addr.arpa"] = localNXDomain
	}
	return z
}()

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

// localFor returns the kind of name (lowercase, no trailing dot). Map lookups with a []byte converted in the index
// expression do not allocate or keep the bytes.
func localFor(name []byte) localKind {
	for i := 0; ; {
		if kind, ok := localZones[string(name[i:])]; ok {
			return kind
		}
		dot := -1
		for j := i; j < len(name); j++ {
			if name[j] == '.' {
				dot = j
				break
			}
		}
		if dot < 0 {
			return localNone
		}
		i = dot + 1
	}
}
