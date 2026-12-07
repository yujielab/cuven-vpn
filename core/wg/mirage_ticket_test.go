package wg

import (
	"crypto/tls"
	"testing"
)

// TestDropUnmarkedTicket (PROBE-1): after a driverless dial the relay treated as unmarked, the relay's crypto/tls
// ticket is forgotten so the next dial goes through the token driver (hasTicket false); a driver dial, or the token
// off, keeps it.
func TestDropUnmarkedTicket(t *testing.T) {
	seed := func() tls.ClientSessionCache {
		c := newTLSTicketCache(tls.NewLRUClientSessionCache(4))
		cs, err := tls.NewResumptionState([]byte("unstamped ticket"), &tls.SessionState{})
		if err != nil {
			t.Fatal(err)
		}
		c.Put("relay.test", cs)
		return c
	}
	key := make([]byte, 32)
	for _, c := range []struct {
		name            string
		stock, token    bool
		wantTicketAfter bool
	}{
		{"stock dial, token on", true, true, false},
		{"driver dial", false, true, true},
		{"token off", true, false, true},
	} {
		cache := seed()
		saved := MirageToken()
		SetMirageToken(c.token)
		p := &https3Pending{opts: https3Options{sessionCache: cache, relayKey: key}, serverName: "relay.test", stockTLS: c.stock}
		p.dropUnmarkedTicket()
		SetMirageToken(saved)
		if got := hasTicket(cache, "relay.test"); got != c.wantTicketAfter {
			t.Errorf("%s: ticket kept %v, want %v", c.name, got, c.wantTicketAfter)
		}
		if !c.wantTicketAfter {
			if keys, _ := cache.(*tlsTicketCache).latest.snapshot(); len(keys) != 0 {
				t.Errorf("%s: the export order still lists %v", c.name, keys)
			}
		}
	}
}
