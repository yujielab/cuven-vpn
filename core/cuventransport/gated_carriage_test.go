package cuventransport

import (
	"bytes"
	"net/http"
	"testing"
)

// TestRelayGrantsGatedCarriage is the grant matrix: rcg keeps fec, dup and spl; a client asking rc and rcg gets rc
// alone (with rc's rule: no fec, spl, dup); a relay that does not offer rcg (one from before it) grants nothing of
// it and leaves the rest as it was; the TCP carrier never gets either.
func TestRelayGrantsGatedCarriage(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	features := func(id byte, bits ...NegBit) string {
		return ClientFeatures{SessionID: [SessionIDSize]byte{id}, CoverLevel: 1, Bits: NegSetOf(bits...)}.Header()
	}
	all := NegSetOf(NegRC, NegRCG, NegFEC, NegSpl, NegDup)
	for _, test := range []struct {
		name           string
		offer          NegSet
		features       string
		wantH3, wantH2 NegSet
	}{
		{"rcg asked", all, features(1, NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegDup)},
		{"rc and rcg asked", all, features(2, NegRC, NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegRC), NegSetOf(NegDup)},
		{"rc asked", all, features(3, NegRC, NegFEC, NegSpl, NegDup), NegSetOf(NegRC), NegSetOf(NegDup)},
		{"old relay (no rcg offered)", NegSetOf(NegRC, NegFEC, NegSpl, NegDup), features(4, NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegFEC, NegSpl, NegDup), NegSetOf(NegDup)},
		{"rcg not asked", all, features(5, NegFEC, NegSpl), NegSetOf(NegFEC, NegSpl), 0},
	} {
		f := tcpStartRelay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: test.offer}}, HTTPS3Options{MaxCoverLevel: 2})
		stream := f.dialTCP(t).open(t, key, test.features)
		_, response := tcpConnectUDP(t, newH3Client(t, f.h3().mustDial(t)), key, test.features)
		for carrier, c := range map[string]struct {
			h    http.Header
			want NegSet
		}{"h2": {stream.response.Header, test.wantH2}, "h3": {response.Header, test.wantH3}} {
			if got, want := c.h.Get(RelayXHeader), (RelayExtras{Granted: c.want}).Header(); got != want {
				t.Errorf("%s over %s: Cuven-Relay-X %q, want %q", test.name, carrier, got, want)
			}
		}
	}
}
