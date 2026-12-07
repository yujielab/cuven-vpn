//go:build fieldlab

package main

import (
	"net/netip"
	"os"
	"strings"
)

// labEgressAllow reads CUVEN_LAB_EGRESS_ALLOW (comma-separated prefixes) into RelayConfig.EgressAllow, for the field
// lab only (build tag fieldlab, never a release): its origin runs in the relay's own network namespace, whose
// addresses TCP-TERM's egress table rightly refuses.
func labEgressAllow() []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Split(os.Getenv("CUVEN_LAB_EGRESS_ALLOW"), ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(f)); err == nil {
			out = append(out, p)
		}
	}
	return out
}
