package cuventransport

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"testing"
)

// TestDownlinkCCMatrix is DESIGN17 E4's compatibility matrix for the downlink controller bits tcc (断路器) and bb3
// (BBRv3): every client kind against every relay kind on both HTTPS carriers. A grant needs a new client asking
// for exactly one of them, a relay offering it, and HTTPS/3; old relays never read the bits, and old clients never
// get them.
func TestDownlinkCCMatrix(t *testing.T) {
	tcc, bb3, bb1 := NegSetOf(NegTCC), NegSetOf(NegBB3), NegSetOf(NegBB1)
	sid := [SessionIDSize]byte(bytes.Repeat([]byte{4}, SessionIDSize))
	clients := []struct {
		name   string
		header string
		asks   NegSet
	}{
		{"asks tcc", ClientFeatures{SessionID: sid, Bits: tcc}.Header(), tcc},
		{"asks bb3", ClientFeatures{SessionID: sid, Bits: bb3}.Header(), bb3},
		{"asks bb1", ClientFeatures{SessionID: sid, Bits: bb1}.Header(), bb1},
		{"asks both", ClientFeatures{SessionID: sid, Bits: tcc | bb3}.Header(), 0},
		{"asks bb1 and bb3", ClientFeatures{SessionID: sid, Bits: bb1 | bb3}.Header(), 0},
		{"asks all three", ClientFeatures{SessionID: sid, Bits: tcc | bb3 | bb1}.Header(), 0},
		{"asks nothing", ClientFeatures{SessionID: sid}.Header(), 0},
		{"old client", "v=1, sid=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, SessionIDSize)) +
			", cover=0", 0},
	}
	relays := []struct {
		name  string
		offer NegSet
	}{
		{"offers both", tcc | bb3},
		{"offers all three", tcc | bb3 | bb1},
		{"offers bb1", bb1},
		{"offers tcc", tcc},
		{"offers bb3", bb3},
		{"offers none", 0},
	}
	for _, c := range clients {
		// A relay from before WP-NEG (caa0d38) reads the header without the bits.
		if old, ok := parseClientFeaturesCAA0D38(c.header); !ok || old.SessionID != sid {
			t.Fatalf("%s: an old relay read %+v, %v", c.name, old, ok)
		}
		for _, r := range relays {
			h := newRelayHub(nil, RelayConfig{Negotiation: Negotiation{Offer: r.offer}}, HTTPS3Options{}, true)
			for _, quic := range []bool{true, false} {
				name := fmt.Sprintf("%s × %s, quic %t", c.name, r.name, quic)
				_, _, granted, headers := h.negotiateCarrier(c.header, quic)
				want := c.asks & r.offer
				if !quic {
					want = 0
				}
				if got := granted.bits & downlinkCC; got != want {
					t.Fatalf("%s: granted %v, want %v", name, got, want)
				}
				// The client learns the grant from Relay-X only; an old client gets no Relay-X at all.
				x := ParseRelayExtras(headers.x)
				if x.Granted&downlinkCC != want || (c.name == "old client" && headers.x != "") {
					t.Fatalf("%s: Relay-X %q", name, headers.x)
				}
			}
		}
	}
}

// TestDownlinkCCNotOnTCPCarrier: a TCP carrier session that asks for one downlink controller, on a relay offering
// both, gets neither in its Relay-X (the h2 relay negotiates with negotiateTCP).
func TestDownlinkCCNotOnTCPCarrier(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: downlinkCC}}, HTTPS3Options{})
	for i, ask := range []NegBit{NegTCC, NegBB3} {
		features := ClientFeatures{SessionID: [SessionIDSize]byte{byte(i + 1)}, Bits: NegSetOf(ask)}.Header()
		stream := f.dialTCP(t).open(t, key, features)
		x := stream.response.Header.Get(RelayXHeader)
		if x == "" || ParseRelayExtras(x).Granted&downlinkCC != 0 {
			t.Fatalf("asking %v over TCP: Relay-X %q", ask, x)
		}
	}
}
