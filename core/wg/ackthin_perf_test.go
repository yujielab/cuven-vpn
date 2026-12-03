package wg

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/ackthin"
)

// TestPerfAckThin is D14-P7's oracle (X8): a bulk download through the tunnel with the client's outbound packets
// batched as iOS's packet flow and the engine's WriteBatch batch them, once without and once with ACK thinning on the
// batch, alternating on new tunnels. It reports goodput and the upstream inner packets and WireGuard bytes per arm.
//
// The gate (ROADMAP16 W2): goodput ≥ baseline − 1 % and upstream packets −30 % in bulk download. Skipped unless
// CUVEN_PERF=1; CUVEN_PERF_RUNS sets the pairs per cell (default 3) and CUVEN_PERF_CARRIERS the carriers.
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestPerfAckThin$' -count=1 -timeout 0 -v
func TestPerfAckThin(t *testing.T) {
	perfRequire(t)
	type cell struct {
		name string
		path func(Carrier) perfPath
	}
	asymmetric := func(carrier Carrier) perfPath {
		// A cellular-like uplink: 5 Mbit/s up, 50 Mbit/s down, 60 ms.
		up := perfImpair{delay: 30 * time.Millisecond, rate: 5_000_000, queue: 100 * time.Millisecond}
		down := perfImpair{delay: 30 * time.Millisecond, rate: 50_000_000, queue: 100 * time.Millisecond}
		return perfPath{carrier: carrier, level: cover.Off, impaired: true, up: up, down: down}
	}
	cells := []cell{
		{"clean", func(c Carrier) perfPath { return perfPath{carrier: c, level: cover.Off} }},
		{"rtt60_50mbit", func(c Carrier) perfPath {
			return perfSymmetric(c, cover.Off, 60*time.Millisecond, 0, 50_000_000, 100*time.Millisecond)
		}},
		{"asym_5up_50down", asymmetric},
		{"rtt60_loss1", func(c Carrier) perfPath {
			return perfSymmetric(c, cover.Off, 60*time.Millisecond, 0.01, 0, 0)
		}},
	}
	measure := perfSeconds(6 * time.Second)
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP, CarrierUDP} {
		if !perfSelected("CUVEN_PERF_CARRIERS", perfPath{carrier: carrier}.name()) {
			continue
		}
		for _, c := range cells {
			if !perfSelected("CUVEN_PERF_CELLS", c.name) {
				continue
			}
			t.Run(perfPath{carrier: carrier}.name()+"/"+c.name, func(t *testing.T) {
				var goodput, packets [2][]float64
				for run := range perfRuns() {
					for _, on := range []bool{run%2 == 1, run%2 == 0} {
						arm := map[bool]int{false: 0, true: 1}[on]
						t.Run(fmt.Sprintf("run%d/thin=%v", run, on), func(t *testing.T) {
							env := perfStart(t, c.path(carrier))
							link, batcher := ackThinConnect(t, env, on)
							r := perfRunBulk(t, link, perfBulk{warm: 2 * time.Second, measure: measure})
							sent, dropped := batcher.counts()
							r["ackthin"] = on
							r["up_inner_packets"] = sent
							r["up_inner_dropped"] = dropped
							r["up_batches"] = batcher.batches.Load()
							perfRecord(t, r)
							seconds := r["seconds"].(float64)
							goodput[arm] = append(goodput[arm], r["goodput_mbit"].(float64))
							// Upstream packets per MB delivered, so a faster arm is not penalised.
							mb := float64(r["bytes"].(int64)) / 1e6
							if mb > 0 && seconds > 0 {
								packets[arm] = append(packets[arm], float64(sent)/mb)
							}
						})
					}
				}
				g0, g1 := median(goodput[0]), median(goodput[1])
				p0, p1 := median(packets[0]), median(packets[1])
				t.Logf("ACKTHIN %s/%s goodput %.1f → %.1f Mbit/s (%+.1f %%), upstream packets per MB %.0f → %.0f (%+.1f %%)",
					perfPath{carrier: carrier}.name(), c.name, g0, g1, 100*(g1/g0-1), p0, p1, 100*(p1/p0-1))
			})
		}
	}
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Clone(values)
	sort.Float64s(sorted)
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

// ackBatcher stands for iOS's packet flow and the engine's WriteBatch: the app's stack hands it packets one at a time;
// a writer goroutine takes what has queued (up to 64), thins the batch when thin is set, and writes the rest to the
// tunnel.
type ackBatcher struct {
	queue   chan []byte
	thinner *ackthin.Thinner
	write   func([]byte) error
	sent    atomic.Uint64
	batches atomic.Uint64
}

func (b *ackBatcher) counts() (sent, dropped uint64) {
	if b.thinner != nil {
		_, dropped = b.thinner.Counts()
	}
	return b.sent.Load(), dropped
}

func (b *ackBatcher) send(packet []byte) error {
	// The stack releases the buffer when send returns.
	b.queue <- slices.Clone(packet)
	return nil
}

func (b *ackBatcher) run(ctx context.Context) {
	var batch [64][]byte
	for {
		n := 0
		select {
		case <-ctx.Done():
			return
		case batch[0] = <-b.queue:
			n = 1
		}
	drain:
		for n < len(batch) {
			select {
			case batch[n] = <-b.queue:
				n++
			default:
				break drain
			}
		}
		packets := batch[:n]
		if b.thinner != nil {
			packets = b.thinner.Thin(packets)
		}
		b.batches.Add(1)
		for _, packet := range packets {
			if b.write(packet) == nil {
				b.sent.Add(1)
			}
		}
		clear(batch[:n])
	}
}

// ackThinConnect is perfConnect with the client's outbound packets going through an ackBatcher.
func ackThinConnect(t *testing.T, env *perfEnv, thin bool) (*perfLink, *ackBatcher) {
	t.Helper()
	batcher := &ackBatcher{queue: make(chan []byte, 512), write: env.client.WritePacket}
	if thin {
		batcher.thinner = &ackthin.Thinner{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var done sync.WaitGroup
	done.Go(func() { batcher.run(ctx) })
	t.Cleanup(func() {
		cancel()
		done.Wait()
	})
	link := &perfLink{
		env:       env,
		path:      env.path,
		probeUp:   func(p []byte, stop <-chan struct{}) bool { return perfPush(env.client.tun, p, stop) },
		probeDown: func(p []byte, stop <-chan struct{}) bool { return perfPush(env.server.tun, p, stop) },
	}
	perfRole("gvisor", func() {
		link.app = itestNewPeer(t, netip.MustParseAddr(itestClient), batcher.send, func(ctx context.Context) ([]byte, error) {
			packet, err := env.client.ReadPacket(ctx)
			if err == nil {
				link.toApp.observe(packet)
			}
			return packet, err
		})
		link.server = itestNewPeer(t, netip.MustParseAddr(itestServer), env.server.tun.inject, func(ctx context.Context) ([]byte, error) {
			select {
			case packet := <-env.server.tun.egress:
				link.toServer.observe(packet)
				return packet, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	})
	return link, batcher
}
