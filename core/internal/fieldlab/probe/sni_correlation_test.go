//go:build fieldlab && advlab

package probe

import (
	"net/netip"
	"testing"
	"time"
)

// TestSNICorrelationStructural (R18 stealth, lab only): the STRUCTURAL active-probing/correlation leg. A censor
// that checks SNI→IP consistency (the lab's AllowList + SNIResolve, censor.go:359; the domain-fronting /
// whitelist-mode model, rules.go BasisAllowList) flags a flow whose TLS SNI does not resolve, in the censor's
// table, to the address the flow connects to. This is deployment-model logic, not a packet measurement, so it is
// labelled "structural": it shows how the three deployments fare, given each one's SNI and where that SNI resolves
// in the real world.
//
//   - VLESS-REALITY borrows a popular SNI the operator does NOT own; by design it resolves (public DNS) to the real
//     site's IPs, not the relay's → the consistency check FLAGS it.
//   - Solomon on its OWN domain presents an SNI whose public DNS points at the relay → consistent → PASSES.
//   - Solomon in bare-IP / no-SNI mode presents no SNI → it does NOT get the consistency pass (and carries the
//     separate no-SNI tell): a name-checking censor has nothing on its list to match.
func TestSNICorrelationStructural(t *testing.T) {
	const borrowed = "www.realsite.example" // REALITY's borrowed popular SNI (owned by someone else)
	const ownDomain = "relay.test"          // Solomon's own domain (operator-owned, DNS → the relay)
	realSiteIP := netip.MustParseAddr("93.184.216.34")
	relayAddr := serverEnd.Addr() // the address the flow actually connects to (the relay)

	// A censor that permits both names but checks that each resolves (its table) to the server it reaches.
	resolve := map[string][]netip.Addr{
		borrowed:  {realSiteIP}, // the borrowed SNI's real public DNS → the real site, not the relay
		ownDomain: {relayAddr},  // the operator's own domain → the relay
	}
	now := time.Unix(1000, 0)
	type cse struct {
		name string
		sni  string
		want Verdict
	}
	for _, k := range []cse{
		{"VLESS-REALITY (borrowed SNI, resolves off-relay)", borrowed, Drop},
		{"Solomon on its own domain (SNI → relay)", ownDomain, Pass},
		{"Solomon bare-IP / no-SNI", "", Drop},
	} {
		// Fresh censor per case so a residual/flow state from one does not touch another.
		cc := NewCensor(Rules{Name: "sni-ip-consistency", SNIAllow: []string{borrowed, ownDomain}, SNIResolve: resolve})
		got := tcpFlow(cc, clientEnd, clientHello(t, k.sni), now)
		cc.Close()
		verdict := "PASS"
		if got != Pass {
			verdict = "FLAGGED"
		}
		t.Logf("%-50s SNI=%-24q -> %s", k.name, k.sni, verdict)
		if got != k.want {
			t.Errorf("%s: got %v, want %v", k.name, got, k.want)
		}
	}
}
