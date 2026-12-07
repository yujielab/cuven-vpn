package wg

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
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

// TestDropTicketAfterCertificateFailure (PROBE-1, Mirage strict): a driverless dial whose handshake failed on the
// certificate (spliced to the decoy) forgets the ticket, so the next dial uses the token driver; other errors and
// driver dials keep it.
func TestDropTicketAfterCertificateFailure(t *testing.T) {
	key := make([]byte, 32)
	for _, c := range []struct {
		name  string
		err   error
		stock bool
		keep  bool
	}{
		{"pin, stock", fmt.Errorf("handshake: %w", errCertificatePin), true, false},
		{"unknown authority, stock", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, true, false},
		{"pin, driver", errCertificatePin, false, true},
		{"timeout, stock", context.DeadlineExceeded, true, true},
	} {
		cache := newTLSTicketCache(tls.NewLRUClientSessionCache(4))
		cs, _ := tls.NewResumptionState([]byte("ticket"), &tls.SessionState{})
		cache.Put("relay.test", cs)
		opts := https3Options{sessionCache: cache, relayKey: key}
		if certificateFailure(c.err) {
			dropUnmarkedTicket(opts, "relay.test", c.stock)
		}
		if got := hasTicket(cache, "relay.test"); got != c.keep {
			t.Errorf("%s: ticket kept %v, want %v", c.name, got, c.keep)
		}
	}
}
