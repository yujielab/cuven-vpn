package main

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestParseEnvelopeV4(t *testing.T) {
	for value, want := range map[string]cuventransport.EnvelopeV4Kinds{
		"": {}, "h3": {H3: true}, "tcp": {TCP: true}, "h3,tcp": {H3: true, TCP: true}, "tcp, h3": {H3: true, TCP: true},
	} {
		if got, err := parseEnvelopeV4(value); err != nil || got != want {
			t.Fatalf("%q: %+v %v", value, got, err)
		}
	}
	if _, err := parseEnvelopeV4("quic"); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}
