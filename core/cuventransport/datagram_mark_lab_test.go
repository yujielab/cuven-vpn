//go:build fieldlab && advlab

package cuventransport

import (
	"bytes"
	"testing"
)

// The lab switch: with the stamp off the tap serves no ticket configuration, and still decides DATAGRAM by the token.
func TestDatagramMarkStampLabSwitch(t *testing.T) {
	SetDatagramMarkStampForLab(false)
	t.Cleanup(func() { SetDatagramMarkStampForLab(true) })
	key := bytes.Repeat([]byte{7}, KeySize)
	ring, err := NewKeyRing([][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	tickets := &markTickets{}
	tickets.bind(newTestCertificate(t).server, newTestCertificate(t).server)
	tap := https3QUICConfig(RelayConfig{}, HTTPS3Options{datagramMark: newMirageRouter(MirageStrict, ring, newTokenCache()),
		datagramTickets: tickets}).ServerHelloTap
	for _, c := range []struct {
		hello  []byte
		offers bool
	}{{tokenHello(t, key), true}, {tokenHello(t, nil), false}} {
		d, err := tap(nil, c.hello)
		if err != nil || d.NoDatagrams == c.offers || d.TLSConfig != nil {
			t.Fatalf("token %v: NoDatagrams %v, TLSConfig %v, %v", c.offers, d.NoDatagrams, d.TLSConfig != nil, err)
		}
	}
}
