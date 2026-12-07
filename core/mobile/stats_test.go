package mobile

import (
	"context"
	"crypto/tls"
	"io"
	"math"
	"runtime"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/wg"
)

func TestStatsBeforeStart(t *testing.T) {
	stats := NewEngine().Stats()
	if stats == nil {
		t.Fatal("Stats() returned nil before Start")
	}
	want := Stats{SmoothedRTTMillis: -1, MinRTTMillis: -1, TunnelCCAutoSwitches: -1, RomeFlowsLost: -1}
	if *stats != want {
		t.Fatalf("Stats() before Start = %+v, want %+v", *stats, want)
	}
}

func TestStatsCountPayload(t *testing.T) {
	udp := testUDP(50000, 443, []byte("payload"))
	allowed := [][]byte{
		testIPv4("198.18.0.7", "1.1.1.1", protocolUDP, udp),
		testIPv6("fd12:3456:789a::2", "2606:4700:4700::1111", protocolUDP, udp),
	}
	blocked := testIPv4("198.18.0.7", "169.254.169.254", protocolUDP, udp)

	t.Run("sent", func(t *testing.T) {
		engine, sink := NewEngine(), &recordingTunnel{}
		defer engine.Stop()
		open := func(context.Context) (packetTunnel, io.Closer, error) { return sink, nil, nil }
		if err := engine.start(1280, packetPolicy{}, open); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := engine.WriteBatch(encodeTestBatch(blocked, allowed[0], allowed[1])); err != nil {
				t.Fatal(err)
			}
		}
		stats := engine.Stats()
		wantBytes := 2 * int64(len(allowed[0])+len(allowed[1]))
		if stats.PayloadPacketsSent != 4 || stats.PayloadBytesSent != wantBytes {
			t.Fatalf("sent %d packets, %d bytes; want 4, %d", stats.PayloadPacketsSent, stats.PayloadBytesSent, wantBytes)
		}
		if stats.PayloadPacketsReceived != 0 || stats.PayloadBytesReceived != 0 {
			t.Fatalf("received %d packets, %d bytes without a read", stats.PayloadPacketsReceived, stats.PayloadBytesReceived)
		}
		// A fake without wireStatsSource cannot measure its carrier.
		if stats.WireBytesSent != -1 || stats.WireBytesReceived != -1 || stats.SmoothedRTTMillis != -1 ||
			stats.MinRTTMillis != -1 || stats.Carrier != "" || stats.KeyExchange != "" {
			t.Fatalf("carrier fields of an unmeasured transport: %+v", *stats)
		}
	})

	t.Run("received", func(t *testing.T) {
		const local, remote = "198.18.0.7", "203.0.113.5"
		engine, tun := NewEngine(), newQueueTunnel()
		defer engine.Stop()
		open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
		if err := engine.start(1280, packetPolicy{blockPlainDNS: true, filterInbound: true}, open); err != nil {
			t.Fatal(err)
		}
		if err := engine.WriteBatch(encodeTestBatch(testIPv4(local, remote, protocolUDP, testUDP(50000, 443, nil)))); err != nil {
			t.Fatal(err)
		}
		reply := testIPv4(remote, local, protocolUDP, testUDP(443, 50000, []byte("answer")))
		tun.inbound <- testIPv4(remote, local, protocolUDP, testUDP(443, 50001, nil)) // dropped
		tun.inbound <- reply
		tun.inbound <- testIPv4(remote, local, protocolTCP, testTCP(443, 22, tcpSYN)) // dropped
		tun.inbound <- reply
		batch, err := engine.ReadBatch()
		if err != nil {
			t.Fatal(err)
		}
		if got := decodeTestBatch(t, batch); len(got) != 2 {
			t.Fatalf("ReadBatch delivered %d packets, want 2", len(got))
		}
		stats := engine.Stats()
		if stats.PayloadPacketsReceived != 2 || stats.PayloadBytesReceived != 2*int64(len(reply)) {
			t.Fatalf("received %d packets, %d bytes; want 2, %d",
				stats.PayloadPacketsReceived, stats.PayloadBytesReceived, 2*len(reply))
		}
	})
}

// wireTunnel is a packet stack that measures its carrier.
type wireTunnel struct {
	recordingTunnel
	sent, received uint64
	srtt, minRTT   time.Duration
	ok             bool
	curve          tls.CurveID
}

func (w *wireTunnel) WireStats() (uint64, uint64, time.Duration, time.Duration, bool) {
	if !w.ok {
		return 0, 0, 0, 0, false
	}
	return w.sent, w.received, w.srtt, w.minRTT, true
}

func (w *wireTunnel) KeyExchange() tls.CurveID { return w.curve }

func TestStatsWireSource(t *testing.T) {
	https3 := &wireTunnel{
		sent: 12345, received: math.MaxUint64, srtt: 42*time.Millisecond + 700*time.Microsecond,
		minRTT: 400 * time.Microsecond, ok: true, curve: tls.X25519MLKEM768,
	}
	plain := &wireTunnel{}
	unsampled := &wireTunnel{sent: 1, received: 2, ok: true, curve: tls.X25519}
	for _, test := range []struct {
		name   string
		https3 bool
		stack  *wireTunnel
		want   Stats
	}{
		{"HTTPS/3", true, https3, Stats{
			WireBytesSent: 12345, WireBytesReceived: math.MaxInt64, SmoothedRTTMillis: 42, MinRTTMillis: 0,
			Carrier: "https3", KeyExchange: "X25519MLKEM768",
		}},
		{"plain UDP", false, plain, Stats{
			WireBytesSent: -1, WireBytesReceived: -1, SmoothedRTTMillis: -1, MinRTTMillis: -1, Carrier: "udp",
		}},
		{"no RTT sample", true, unsampled, Stats{
			WireBytesSent: 1, WireBytesReceived: 2, SmoothedRTTMillis: -1, MinRTTMillis: -1,
			Carrier: "https3", KeyExchange: "X25519",
		}},
	} {
		// The fake transport counts no obfuscation or recovery.
		test.want.PaddingBytesSent, test.want.PaddingBytesReceived = -1, -1
		test.want.CoverBytesSent, test.want.CoverBytesReceived = -1, -1
		test.want.CarrierReconnects, test.want.PathMigrations, test.want.CarrierFallbacks = -1, -1, -1
		test.want.DatagramsSent, test.want.CapsulesSent, test.want.CapsuleDrops = -1, -1, -1
		test.want.SplitPiecesSent, test.want.SplitPiecesReceived, test.want.SplitIncomplete = -1, -1, -1
		test.want.FECRepairsSent, test.want.FECRepairBytes, test.want.FECRetransmits = -1, -1, -1
		test.want.FECRecovered, test.want.FECOverBudget, test.want.FECLevel = -1, -1, -1
		// Nor does it have a throttle controller.
		test.want.ThrottleRuleAgree, test.want.ThrottleRuleDiffer, test.want.ThrottleCandidateEarlier = -1, -1, -1
		// Shaping 0 runs no provable shaper.
		shaperOff.fill(&test.want)
		// Nor a selectable congestion controller; 自动 is not chosen.
		test.want.TunnelCCFallbacks, test.want.TunnelCCAutoSwitches = -1, -1
		// Nor does it count envelopes sent while idle.
		test.want.IdlePacketsSent = -1
		test.want.Wakes, test.want.WakeRedials, test.want.IdleKeeperRamps = -1, -1, -1
		t.Run(test.name, func(t *testing.T) {
			hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return test.stack, nil })
			engine := NewEngine()
			if err := engine.SetTunnelCC(tunnelCCNewReno); err != nil { // 自动 is not chosen (it is the default now)
				t.Fatal(err)
			}
			if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280,
				false, false, test.https3, "relay.example", "", 0); err != nil {
				t.Fatal(err)
			}
			test.want.RomeFlowsLost = -1 // not on Rome: unknown
			if got := *engine.Stats(); got != test.want {
				t.Fatalf("Stats() = %+v, want %+v", got, test.want)
			}
			packet := testIPv4("198.18.0.7", "1.1.1.1", protocolUDP, testUDP(50000, 443, nil))
			if err := engine.WriteBatch(encodeTestBatch(packet)); err != nil {
				t.Fatal(err)
			}

			engine.Stop()
			want := test.want
			want.SmoothedRTTMillis, want.MinRTTMillis = -1, -1
			want.PayloadPacketsSent, want.PayloadBytesSent = 1, int64(len(packet))
			for range 2 {
				if got := *engine.Stats(); got != want {
					t.Fatalf("Stats() after Stop = %+v, want %+v", got, want)
				}
			}
			// Writes after Stop change nothing.
			if err := engine.WriteBatch(encodeTestBatch(packet)); err == nil {
				t.Fatal("WriteBatch succeeded after Stop")
			}
			engine.Stop()
			if got := *engine.Stats(); got != want {
				t.Fatalf("Stats() after a second Stop = %+v, want %+v", got, want)
			}
		})
	}
}

func TestStatsCarrierNames(t *testing.T) {
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return &recordingTunnel{}, nil })
	for _, https3 := range []bool{false, true} {
		engine := NewEngine()
		if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280,
			false, false, https3, "relay.example", "", 0); err != nil {
			t.Fatal(err)
		}
		want := map[bool]string{false: "udp", true: "https3"}[https3]
		if got := engine.Stats(); got.Carrier != want || got.WireBytesSent != -1 {
			t.Fatalf("https3 %v: Stats() = %+v, want carrier %q and wire -1", https3, *got, want)
		}
		engine.Stop()
	}
}

func TestStatsConcurrentWithStop(t *testing.T) {
	stack := &wireTunnel{sent: 10, received: 20, srtt: time.Millisecond, minRTT: time.Millisecond, ok: true, curve: tls.X25519MLKEM768}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	engine := NewEngine()
	if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280,
		false, false, true, "relay.example", "", 0); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			var previous int64
			for {
				stats := engine.Stats()
				if stats == nil || stats.PayloadPacketsSent < previous {
					t.Error("Stats() returned nil or a decreasing count")
					return
				}
				previous = stats.PayloadPacketsSent
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	packet := encodeTestBatch(testIPv4("198.18.0.7", "1.1.1.1", protocolUDP, testUDP(50000, 443, nil)))
	writer := make(chan struct{})
	go func() {
		defer close(writer)
		for range 200 {
			if err := engine.WriteBatch(packet); err != nil {
				return
			}
		}
	}()
	time.Sleep(5 * time.Millisecond)
	engine.Stop()
	<-writer
	close(stop)
	readers.Wait()
	if stats := engine.Stats(); stats.Carrier != "https3" || stats.WireBytesSent != 10 || stats.SmoothedRTTMillis != -1 {
		t.Fatalf("Stats() after Stop = %+v", *stats)
	}
}

// shadowTunnel is a fake WireGuard stack with a throttle shadow.
type shadowTunnel struct{ wireTunnel }

func (*shadowTunnel) ThrottleShadow() wg.ThrottleShadow {
	return wg.ThrottleShadow{Agree: 4, Differ: 1, CandidateEarlier: 2}
}

func TestStatsThrottleShadow(t *testing.T) {
	for _, https3 := range []bool{true, false} {
		stack := &shadowTunnel{wireTunnel{ok: true}}
		hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
		engine := NewEngine()
		if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280,
			false, false, https3, "relay.example", "", 0); err != nil {
			t.Fatal(err)
		}
		got := engine.Stats()
		want := [3]int64{4, 1, 2}
		if !https3 {
			want = [3]int64{-1, -1, -1}
		}
		if [3]int64{got.ThrottleRuleAgree, got.ThrottleRuleDiffer, got.ThrottleCandidateEarlier} != want {
			t.Fatalf("https3 %v: %+v", https3, got)
		}
		engine.Stop()
	}
}

// TestReadMemoryTracksTheLiveHeap is the memory instrument's oracle on the Go side: the figure 诊断 › 扩展资源
// shows is the heap the collector found live, it grows by what the core keeps reachable and falls when that is
// released, and it is there without an engine.
func TestReadMemoryTracksTheLiveHeap(t *testing.T) {
	// The runtime still publishes the metric, as a uint64: a renamed one would read 0 for ever.
	found := false
	for _, description := range metrics.All() {
		if description.Name == liveHeapMetric {
			found = description.Kind == metrics.KindUint64 && !description.Cumulative
		}
	}
	if !found {
		t.Fatalf("runtime/metrics has no uint64 gauge %s", liveHeapMetric)
	}

	const held = 24 << 20
	runtime.GC()
	before := ReadMemory()
	if before == nil || before.GoHeapLive <= 0 {
		t.Fatalf("ReadMemory() after a collection = %+v, want a positive live heap", before)
	}
	keep := make([]byte, held)
	for i := range keep {
		keep[i] = byte(i)
	}
	runtime.GC()
	holding := ReadMemory().GoHeapLive
	runtime.KeepAlive(keep)
	if holding < before.GoHeapLive+held*9/10 {
		t.Fatalf("live heap %d while holding %d bytes, want at least %d", holding, held, before.GoHeapLive+held*9/10)
	}
	keep = nil
	runtime.GC()
	if released := ReadMemory().GoHeapLive; released > holding-held*9/10 {
		t.Fatalf("live heap %d after releasing %d bytes, was %d", released, held, holding)
	}
}

// TestReadMemoryConcurrent reads the figures from many goroutines while others allocate, as the extension's
// replies and mailbox queues may (under -race).
func TestReadMemoryConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var sink [][]byte
			for range 200 {
				if memory := ReadMemory(); memory == nil || memory.GoHeapLive < 0 {
					t.Error("ReadMemory() returned nil or a negative heap")
					return
				}
				sink = append(sink, make([]byte, 4096))
			}
			runtime.KeepAlive(sink)
		}()
	}
	wg.Wait()
}

// BenchmarkReadMemory: the cost of one figure per 监控 second, off the packet path.
func BenchmarkReadMemory(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		ReadMemory()
	}
}

func TestShaperReadingModule(t *testing.T) {
	reading := shaperReading{read: true, on: true}
	reading.stats.Module = true
	reading.stats.Digest[0], reading.stats.Digest[3] = 0x29, 0x88
	reading.stats.Draws, reading.stats.Lengthened, reading.stats.BudgetEmpty = 10, 4, 1
	reading.stats.Meter.N, reading.stats.Meter.WireLow, reading.stats.Meter.Shown = 12000, 1.7, true
	var stats Stats
	reading.fill(&stats)
	if stats.ShaperModel != "module" || stats.ChannelVersion != "模块 v2 · 29000088" || stats.ChannelDraws != 10 ||
		stats.ChannelLengthened != 4 || stats.ChannelBudgetEmpty != 1 || stats.LengthEnvelopes != 12000 ||
		stats.LengthWireLow != 1.7 || !stats.LengthShown {
		t.Fatalf("stats %+v", stats)
	}
}
