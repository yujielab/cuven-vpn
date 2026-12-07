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

func TestExchanges(t *testing.T) {
	server := netip.MustParseAddrPort("10.200.0.1:443")
	client := netip.MustParseAddrPort("10.200.0.2:40000")
	t0 := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	packets := []Packet{
		{Time: t0.Add(time.Second), Src: client, Dst: server, Payload: make([]byte, 100)},
		{Time: t0.Add(time.Second + 20*time.Millisecond), Src: server, Dst: client, Payload: make([]byte, 30)},
		{Time: t0.Add(5 * time.Second), Src: client, Dst: server, Payload: make([]byte, 7)},
	}
	got := Exchanges(packets, server, t0, t0.Add(time.Minute))
	want := []Exchange{{StartMs: 1000, EndMs: 1020, Packets: 2, Up: 1, Down: 1, UpBytes: 100, DownBytes: 30}, {StartMs: 5000, EndMs: 5000, Packets: 1, Up: 1, UpBytes: 7}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
