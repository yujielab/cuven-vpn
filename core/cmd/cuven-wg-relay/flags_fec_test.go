package main

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestDefaultsOfferFECBesideEV4: the relay's defaults (Solomon push) offer fec and envelope v4 on HTTPS/3 together.
// With the client's defaults (the push's LossRepair in 标准, ev4 asked by default), wg's
// TestHTTPS3LossRepairOverEnvelopeV4 runs that pair end to end: fec is granted beside ev4 and repairs. Together they
// keep the push's loss repair from being switched off again by a carrier default (shield's UDP cells found it off).
func TestDefaultsOfferFECBesideEV4(t *testing.T) {
	n, err := parseCC(t)
	if err != nil {
		t.Fatal(err)
	}
	if !n.Offer.Has(cuventransport.NegFEC) || !n.Offer.Has(cuventransport.NegEV4) || !n.EnvelopeV4.H3 {
		t.Fatalf("default offer %v, ev4 kinds %+v: want fec and ev4 on h3", n.Offer, n.EnvelopeV4)
	}
}
