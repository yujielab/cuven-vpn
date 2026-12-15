package cuventransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// TestCoverRetransmissionTell pins P6 (docs/research/solomon-security-review.md, M2) on the relay's downlink. An
// on-path observer drops packets of a session (3 % each way, the loss proxy) and asks of each drop whether a
// size-matched copy follows about one RTT later. That copy exists exactly when the dropped envelope rode the request
// stream (QUIC retransmits stream data, never a DATAGRAM) or was a numbered SeqData (LOSSY-1 resends what the peer
// NACKs; ordered release at every level). The client here reads which way each envelope came and opens it, so it
// knows both the observer's feature (resent if dropped) and the truth (data or cover). The observer wins if the
// feature separates data from cover among envelopes of the same size: the weighted per-size AUC. With P6 on it must
// stay near 0.5 in every mode; with P6 off (the former rule) rc, lossy capsules, fec and ord give it away.
func TestCoverRetransmissionTell(t *testing.T) {
	if testing.Short() {
		t.Skip("3 to 15 s per arm")
	}
	for _, mode := range []string{"rc", "lossy", "fec", "ord"} {
		for _, on := range []bool{false, true} {
			name := mode + "/p6-off"
			if on {
				name = mode + "/p6-on"
			}
			t.Run(name, func(t *testing.T) {
				auc, n := coverTellRun(t, mode, on)
				t.Logf("%s: weighted per-size AUC of resent-if-dropped, data against cover, %.3f (%d data, %d cover)", name, auc, n[0], n[1])
				if n[0] < 100 || n[1] < 40 {
					t.Fatalf("too few envelopes: %d data, %d cover", n[0], n[1])
				}
				switch {
				case on && (auc > 0.65 || auc < 0.35):
					t.Errorf("P6 on: retransmission separates data from cover (AUC %.3f)", auc)
				case !on && auc < 0.8:
					t.Errorf("P6 off: the former tell should show (AUC %.3f); the test no longer sees it", auc)
				}
			})
		}
	}
}

// coverSeen is one downlink envelope as the client saw it.
type coverSeen struct {
	size   int  // the envelope's length on the wire
	cover  bool // the truth
	resent bool // the observer's feature: the envelope would be resent if dropped
}

func coverTellRun(t *testing.T, mode string, p6 bool) (float64, [2]int) {
	SetCoverFollowsData(p6)
	t.Cleanup(func() { SetCoverFollowsData(true) })
	key := bytes.Repeat([]byte{7}, KeySize)
	var offer, ask NegSet
	switch mode {
	case "rc":
		offer, ask = NegSetOf(NegRC), NegSetOf(NegRC)
	case "lossy":
		was := lossyCapsuleThreshold
		// A threshold just above zero: once the observer's drops show in a sample the meter stays reliable, so the
		// arm measures the rule and not the meter's state changes under a loaded machine (the control's power).
		SetLossyCapsule(1e-6)
		t.Cleanup(func() { SetLossyCapsule(was) })
	case "fec":
		offer, ask = NegSetOf(NegFEC), NegSetOf(NegFEC)
	case "ord":
		offer, ask = NegSetOf(NegFEC, NegOrd), NegSetOf(NegFEC, NegOrd)
	}
	f := startHTTPS3Relay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: offer}}, HTTPS3Options{MaxCoverLevel: 2})
	var loss atomic.Uint64
	f.addr = newRandomLossProxy(t, f.addr, 5*time.Millisecond, &loss)
	client := newH3Client(t, f.mustDial(t))
	features := ClientFeatures{SessionID: [SessionIDSize]byte{9}, CoverLevel: 2, Bits: ask}.Header()
	stream, response := tcpConnectUDP(t, client, key, features)
	if granted := ParseRelayExtras(response.Header.Get(RelayXHeader)).Granted; granted&offer != offer {
		t.Fatalf("granted %v, want %v", granted, offer)
	}
	codec := mustCodec(t, key, client, stream)

	// One uplink message teaches the upstream socket the relay's address.
	first := wgTransportMessage(96)
	up, err := codec.Seal(ClientToServer, Data, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := SendConnectUDP(stream, up); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = f.upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, relayAddr, err := f.upstream.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	loss.Store(30_000) // the observer drops 3 % each way from here

	var mu sync.Mutex
	var seen []coverSeen
	record := func(envelope []byte, onStream bool) {
		kind, payload, err := codec.Open(ServerToClient, envelope)
		if err != nil {
			return
		}
		s := coverSeen{size: len(envelope), resent: onStream}
		switch kind {
		case Data:
		case Cover:
			s.cover = true
		case SeqData:
			_, _, msg, err := ParseSeqData(payload)
			if err != nil || len(msg) == 0 {
				return // a report
			}
			s.cover, s.resent = msg[0] == 0, true
		default:
			return
		}
		mu.Lock()
		seen = append(seen, s)
		mu.Unlock()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for {
			data, err := stream.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if envelope, ok := ParseConnectUDPDatagram(data); ok {
				record(envelope, false)
			}
		}
	}()
	go func() {
		parser := http3.NewCapsuleParser(CapsuleReader(stream))
		scratch := make([]byte, MaxDatagramSize)
		for {
			envelope, err := ReadConnectUDPCapsule(parser, scratch)
			if err != nil {
				return
			}
			record(envelope, true)
		}
	}()
	// The download: WireGuard-sized messages of every size, one every 3 ms, with pauses the cover fills.
	rng := rand.New(rand.NewPCG(1, 2))
	start := time.Now()
	covers := func() (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range seen {
			if s.cover {
				n++
			}
		}
		return n
	}
	for i := 0; time.Since(start) < 3*time.Second || covers() < 40 && time.Since(start) < 15*time.Second; i++ {
		if _, err := f.upstream.WriteToUDP(wgTransportMessage(32+16*rng.IntN(75)), relayAddr); err != nil {
			t.Fatal(err)
		}
		if i%8 == 7 {
			time.Sleep(80 * time.Millisecond)
		} else {
			time.Sleep(3 * time.Millisecond)
		}
	}
	time.Sleep(300 * time.Millisecond)
	cancel()
	mu.Lock()
	defer mu.Unlock()
	return sizeMatchedAUC(seen)
}

// wgTransportMessage is a WireGuard transport message (type 4) of n bytes.
func wgTransportMessage(n int) []byte {
	m := make([]byte, n)
	binary.LittleEndian.PutUint32(m, 4)
	for i := 16; i < n; i++ {
		m[i] = byte(i)
	}
	return m
}

// sizeMatchedAUC is the AUC of the resent feature for telling data (positive) from cover, computed within 64-byte
// size classes and weighted by each class's cover count: the observer sees sizes, so only a difference between data
// and cover of the same size is a tell of retransmission. Classes without both kinds add nothing. It also returns the
// data and cover counts.
func sizeMatchedAUC(seen []coverSeen) (float64, [2]int) {
	type class struct{ data, cover [2]int } // [not resent, resent]
	classes := map[int]*class{}
	var n [2]int
	for _, s := range seen {
		c := classes[s.size/64]
		if c == nil {
			c = &class{}
			classes[s.size/64] = c
		}
		r := 0
		if s.resent {
			r = 1
		}
		if s.cover {
			c.cover[r]++
			n[1]++
		} else {
			c.data[r]++
			n[0]++
		}
	}
	keys := make([]int, 0, len(classes))
	for k := range classes {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var sum, weight float64
	for _, k := range keys {
		c := classes[k]
		d, v := c.data[0]+c.data[1], c.cover[0]+c.cover[1]
		if d == 0 || v == 0 {
			continue
		}
		// P(score_data > score_cover) + ½ P(equal), with the binary score resent.
		pd, pv := float64(c.data[1])/float64(d), float64(c.cover[1])/float64(v)
		auc := pd*(1-pv) + 0.5*(pd*pv+(1-pd)*(1-pv))
		sum += auc * float64(v)
		weight += float64(v)
	}
	if weight == 0 {
		return 0.5, n
	}
	return sum / weight, n
}
