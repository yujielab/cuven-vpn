//go:build fieldlab

package privacy

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestIdle(t *testing.T) {
	server := netip.MustParseAddrPort("10.200.0.1:443")
	client := netip.MustParseAddrPort("10.200.0.2:40000")
	other := netip.MustParseAddrPort("10.200.0.9:53")
	t0 := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	up := func(d time.Duration) Packet { return Packet{Time: at(d), Src: client, Dst: server, UDP: true} }
	down := func(d time.Duration) Packet { return Packet{Time: at(d), Src: server, Dst: client, UDP: true} }
	var pingAck []Packet
	for i := range 6 {
		start := time.Duration(i) * 10 * time.Second
		pingAck = append(pingAck, up(start), down(start+2*time.Millisecond))
	}
	var spaced []Packet
	for d := time.Duration(0); d <= 2*time.Second; d += 400 * time.Millisecond {
		spaced = append(spaced, up(d))
	}
	for _, c := range []struct {
		name      string
		packets   []Packet
		from, to  time.Duration
		count     int
		exchanges int
		gaps      []time.Duration
	}{
		{"PING and ACK 2 ms apart every 10 s", pingAck, 0, time.Minute, 12, 6,
			[]time.Duration{10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second}},
		{"one lone packet", []Packet{up(time.Second)}, 0, time.Minute, 1, 1, nil},
		{"packets 400 ms apart over 2 s", spaced, 0, time.Minute, 6, 1, nil},
		{"outside the window and other flows ignored", append([]Packet{up(-time.Second), down(5 * time.Second),
			{Time: at(6 * time.Second), Src: client, Dst: other, UDP: true}, up(time.Minute)}, nil...),
			0, time.Minute, 1, 1, nil},
	} {
		count, exchanges, gaps := Idle(c.packets, server, at(c.from), at(c.to))
		if count != c.count || exchanges != c.exchanges || !slices.Equal(gaps, c.gaps) {
			t.Errorf("%s: got %d packets, %d exchanges, gaps %v; want %d, %d, %v", c.name, count, exchanges, gaps, c.count, c.exchanges, c.gaps)
		}
		if c.name == "PING and ACK 2 ms apart every 10 s" && Median(gaps) != 10*time.Second {
			t.Errorf("median %v, want 10 s", Median(gaps))
		}
	}
}
