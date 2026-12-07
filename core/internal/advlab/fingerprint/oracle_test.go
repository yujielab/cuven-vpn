//go:build advlab

package fingerprint

import (
	"context"
	"crypto/tls"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

const chromiumFlights = "../../../testdata/personas/chromium-158-quic-flights.jsonl"

func loadChromium(t *testing.T) []*Flight {
	t.Helper()
	f, err := os.Open(chromiumFlights)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h, raw, err := ReadCaptures(f)
	if err != nil {
		t.Fatal(err)
	}
	if h.Name != CaptureName || len(raw) < 40 {
		t.Fatalf("capture header %+v, %d flights", h, len(raw))
	}
	var out []*Flight
	for i, d := range raw {
		fl, err := ParseFlight(d)
		if err != nil {
			t.Fatalf("flight %d: %v", i, err)
		}
		out = append(out, fl)
	}
	return out
}

// ownSocket, as a source connection ID length, dials with quic.Dial: a socket of the connection's own, whose
// single-use transport is the only one that allows an empty client SCID.
const ownSocket = -1

// recordQUIC dials a recorder n times with config and returns each first flight.
func recordQUIC(t *testing.T, n int, config func() (*quic.Config, int)) []*Flight {
	t.Helper()
	var out []*Flight
	for range n {
		r, err := NewRecorder()
		if err != nil {
			t.Fatal(err)
		}
		qc, scid := config()
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		tc := &tls.Config{ServerName: CaptureName, NextProtos: []string{"h3"}}
		var tr *quic.Transport
		if scid == ownSocket {
			go quic.Dial(ctx, socket, r.Addr(), tc, qc)
		} else {
			tr = &quic.Transport{Conn: socket, ConnectionIDLength: scid}
			go tr.Dial(ctx, r.Addr(), tc, qc)
		}
		fl, _, err := r.Wait(ctx)
		cancel()
		if tr != nil {
			tr.Close()
		}
		socket.Close()
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fl)
	}
	return out
}

func stockQUIC() (*quic.Config, int) { return &quic.Config{}, 0 }

// chromiumPersona dials with the committed persona; own dials as the Rome client does (ROME-v1 §4.4), with a socket
// of its own and an empty SCID, Chromium's.
func chromiumPersona(t *testing.T, own bool) func() (*quic.Config, int) {
	data, err := os.ReadFile("../../../chrometls/persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := persona.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	scid := p.Initial.SCIDLength
	if own {
		p.Initial.SCIDLength, scid = 0, ownSocket
	}
	return func() (*quic.Config, int) {
		c, err := chrometls.QUICPersonaConfig(&quic.Config{}, chrometls.QUICOptions{Pin: make([]byte, 32), Persona: p, OwnSocket: own})
		if err != nil {
			t.Fatal(err)
		}
		return c, scid
	}
}

func features(flights []*Flight) []Features {
	out := make([]Features, len(flights))
	for i, f := range flights {
		out[i] = FlightFeatures(f)
	}
	return out
}

func group(fs []Features, g string) []Features {
	out := make([]Features, len(fs))
	for i, f := range fs {
		out[i] = f.Group(Groups[g])
	}
	return out
}

func newLogistic() Classifier { return &Logistic{} }

// TestOracleOfTheOracle (DESIGN14 P0): the suite must tell stock quic-go from Chromium (AUC ≥ 0.99, known
// different) and must not tell two disjoint halves of the Chromium set apart (AUC ≤ 0.53, known same).
func TestOracleOfTheOracle(t *testing.T) {
	chromium := features(loadChromium(t))
	stock := features(recordQUIC(t, len(chromium), stockQUIC))
	s, err := Separate(stock, chromium, newLogistic, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stock quic-go vs Chromium: AUC %.3f [%.3f, %.3f], %d features, top %v", s.AUC, s.Low, s.High, s.Features, s.TopWeights)
	if s.AUC < 0.99 {
		t.Fatalf("stock quic-go vs Chromium: AUC %.3f < 0.99", s.AUC)
	}
	// Halves: the mean over several random splits, so one lucky split does not decide.
	var sum float64
	const splits = 10
	rng := rand.New(rand.NewPCG(7, 7))
	for i := range splits {
		perm := rng.Perm(len(chromium))
		var a, b []Features
		for j, k := range perm {
			if j%2 == 0 {
				a = append(a, chromium[k])
			} else {
				b = append(b, chromium[k])
			}
		}
		h, err := Separate(a, b, newLogistic, uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		sum += h.AUC
	}
	// Two-sided: a classifier that anti-learns (AUC well below 0.5) has
	// found structure too.
	if mean := sum / splits; math.Abs(mean-0.5) > 0.03 {
		t.Fatalf("Chromium halves: mean AUC %.3f, more than 0.03 from 0.5", mean)
	} else {
		t.Logf("Chromium halves: mean AUC %.3f over %d splits", mean, splits)
	}
}

// TestP2Oracle measures the QUIC persona (chromium-158-loopback) against Chromium per feature group. DESIGN14's gate
// is AUC ≤ 0.55 per group with N ≥ 2000 per side; with the committed set it only reports (see the persona's
// README): the QUIC persona stays off and 实验性 until the gate passes.
// "own socket" is the persona as the Rome client sends it (ROME-v1 §4.4): an empty SCID on a socket of its own.
func TestP2Oracle(t *testing.T) {
	chromium := features(loadChromium(t))
	for _, own := range []bool{false, true} {
		name := "persona"
		if own {
			name = "persona, own socket"
		}
		persona := features(recordQUIC(t, len(chromium), chromiumPersona(t, own)))
		for _, g := range []string{"hello", "transport", "initial"} {
			s, err := Separate(group(persona, g), group(chromium, g), newLogistic, 3)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s vs Chromium, %s: AUC %.3f [%.3f, %.3f], N %d/%d, top %v", name, g, s.AUC, s.Low, s.High, s.N0, s.N1, s.TopWeights)
		}
	}
}
