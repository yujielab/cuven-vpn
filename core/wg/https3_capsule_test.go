package wg

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// itestCapsulePath opens an HTTPS/3 client over a path whose MTU keeps
// full-size envelopes out of QUIC datagrams (a 1300-byte UDP payload, as during
// path MTU discovery or on a 1400-byte path), with delay each way.
func itestCapsulePath(t *testing.T, ctx context.Context, delay time.Duration, level cover.Level) (*itestEnv, *Tunnel) {
	t.Helper()
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	env.quic.mtu.Store(1300)
	cfg := env.cfg
	cfg.Obfuscation = level
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	client := itestOpen(t, ctx, cfg, itestHealth())
	if carrier := client.Carrier(); carrier != "https3" {
		t.Fatalf("carrier %q, want https3", carrier)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
	env.quic.delay.Store(int64(delay))
	return env, client
}

// hs throughput spec A: a burst of full-size downstream packets that must go
// as DATAGRAM capsules (larger than a slow-start burst's share of the old
// 64 KiB stream window) arrives whole: the client's receive window has room,
// so the relay drops none under flow control. Upstream, every full-size
// envelope is counted as a capsule sent or dropped. The window is granted at
// authorization (patch 22), so it holds with the QUIC persona's small
// advertised windows too.
func TestHTTPS3CapsuleBurst(t *testing.T) {
	t.Run("standard", testHTTPS3CapsuleBurst)
	t.Run("QUIC persona", func(t *testing.T) {
		chrometls.SetQUICPersona(true)
		t.Cleanup(func() { chrometls.SetQUICPersona(false); chrometls.UsePersona(nil) })
		testHTTPS3CapsuleBurst(t)
	})
}

func testHTTPS3CapsuleBurst(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	env, client := itestCapsulePath(t, ctx, 20*time.Millisecond, cover.Off)
	const burst = 60 // about 80 KB of capsules; within the loopback socket buffers
	received := make(chan uint64, burst)
	go func() {
		for {
			packet, err := client.ReadPacket(ctx)
			if err != nil {
				return
			}
			if len(packet) == 1280 {
				received <- binary.BigEndian.Uint64(packet[len(packet)-8:])
			}
		}
	}()
	for i := range uint64(burst) {
		packet := makeTestPacket(itestServer, itestClient, 1280)
		binary.BigEndian.PutUint64(packet[len(packet)-8:], i+1)
		if err := env.server.tun.inject(packet); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[uint64]bool{}
	timeout := time.After(5 * time.Second)
	for len(seen) < burst {
		select {
		case n := <-received:
			seen[n] = true
		case <-timeout:
			t.Fatalf("%d of %d full-size downstream packets arrived", len(seen), burst)
		}
	}
	before := client.Counters()
	for range burst {
		if err := client.WritePacket(makeTestPacket(itestClient, itestServer, 1280)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := client.Counters()
		// The relay's receive window is edge's (its initial 64 KiB still drops
		// some); until it grows, this checks that every full-size envelope is
		// counted, and that some went as capsules.
		if sent, dropped := c.CapsulesSent-before.CapsulesSent, c.CapsuleDrops-before.CapsuleDrops; sent+dropped >= burst && sent > 0 {
			t.Logf("upstream: %d capsules sent, %d dropped", sent, dropped)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("counters %+v after %+v: not every full-size envelope counted", c, before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// hs throughput spec B: on a fresh connection whose datagram room is below
// MaxDatagramSize, padded envelopes of packets that fit the room all go as
// datagrams: the writer sizes from the connection's current limit, not 1452.
func TestHTTPS3PaddingFitsRoom(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	env, client := itestCapsulePath(t, ctx, 0, cover.Strong)
	for range 50 {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1000)
	}
	// Since the connection began, the warm-up round trip included: a refusal
	// there would teach the old writer the limit and hide the first capsule.
	if c := client.Counters(); c.CapsulesSent != 0 || c.CapsuleDrops != 0 || c.DatagramsSent < 50 {
		t.Fatalf("capsules: %+v", c)
	}
}

// unsentStream is a capsule stream with a fixed unsent backlog.
type unsentStream struct {
	unsent, writes int
}

func (s *unsentStream) SendDatagram(b []byte) error {
	return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
}
func (s *unsentStream) TryWriteAll(b []byte) error { s.writes++; return nil }
func (s *unsentStream) UnsentBytes() int           { return s.unsent }

// Lead decision 3: a capsule that would leave more than the backlog bound
// unsent in the stream is dropped and reported as such, so the larger
// windows do not trade drops for a standing queue.
func TestCapsuleBacklogBound(t *testing.T) {
	for _, tc := range []struct {
		cwnd uint64
		srtt time.Duration
		want int
	}{
		{0, 0, minCapsuleBacklog},
		{400 << 10, 0, minCapsuleBacklog},
		{40 << 10, 80 * time.Millisecond, minCapsuleBacklog}, // 25 KiB in 50 ms
		{400 << 10, 80 * time.Millisecond, 250 << 10},        // 20 Mbit/s-ish: 5 MiB/s for 50 ms
		{1 << 40, time.Microsecond, 1 << 30},
	} {
		if got := capsuleBacklog(tc.cwnd, tc.srtt); got != tc.want {
			t.Errorf("capsuleBacklog(%d, %v) = %d, want %d", tc.cwnd, tc.srtt, got, tc.want)
		}
	}
	envelope := make([]byte, cuventransport.MaxDatagramSize)
	for _, tc := range []struct {
		unsent int
		want   cuventransport.SendPath
	}{
		{0, cuventransport.SentCapsule},
		{minCapsuleBacklog - 2000, cuventransport.SentCapsule},
		{minCapsuleBacklog - 1000, cuventransport.DroppedCapsule},
	} {
		stream := &unsentStream{unsent: tc.unsent}
		w := newDatagramLimiter(stream, 0)
		w.backlog = func() int { return minCapsuleBacklog }
		if path, err := cuventransport.SendConnectUDPPath(w, envelope); err != nil || path != tc.want {
			t.Errorf("%d unsent: %v, %v; want %v", tc.unsent, path, err, tc.want)
		}
		if tc.want == cuventransport.DroppedCapsule && stream.writes != 0 {
			t.Errorf("%d unsent: a dropped capsule was written", tc.unsent)
		}
	}
}
