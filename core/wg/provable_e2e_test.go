package wg

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
	"github.com/yujielab/cuven-vpn/core/shaping/channel/solve"
)

// DESIGN12-U1 end to end: the provable size channel (shaping.NewProvable,
// mode 1) on every carrier. File claimed by the shape track.

type sizeCall struct{ minWire, maxWire, wire int }

// recordingProvable records every size the provable policy chooses.
type recordingProvable struct {
	p     *shaping.Provable
	mu    sync.Mutex
	calls []sizeCall
}

func (r *recordingProvable) TargetSize(d cuventransport.Direction, k cuventransport.Kind, minWire, maxWire int) int {
	w := r.p.TargetSize(d, k, minWire, maxWire)
	r.mu.Lock()
	r.calls = append(r.calls, sizeCall{minWire, maxWire, w})
	r.mu.Unlock()
	return w
}

func newRecordingProvable(t *testing.T) *recordingProvable {
	t.Helper()
	p, err := shaping.NewProvable()
	if err != nil {
		t.Fatal(err)
	}
	return &recordingProvable{p: p}
}

// check verifies every recorded size: inside [minWire, maxWire], at or above
// the default draw's floor, and either an output of the table the limit
// selects or an unchanged default draw.
func (r *recordingProvable) check(t *testing.T) []int {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.calls) == 0 {
		t.Fatal("the provable policy sized no envelope")
	}
	var sizes []int
	for _, c := range r.calls {
		sizes = append(sizes, c.wire)
		if c.maxWire <= c.minWire {
			if c.wire != c.minWire {
				t.Fatalf("%+v: a full envelope was resized", c)
			}
			continue
		}
		limit := min(c.maxWire, cuventransport.MaxDatagramSize)
		if c.wire < c.minWire || c.wire > limit {
			t.Fatalf("%+v: outside [minWire, maxWire]", c)
		}
		if floor := drawFloor(c.minWire, limit); c.wire < floor {
			t.Fatalf("%+v: below the floor %d", c, floor)
		}
		table := 0
		for _, g := range solve.GridLimits {
			if g <= limit {
				table = g
			}
		}
		defaultDraw := c.wire <= c.minWire+32 || slices.Contains(cuventransport.WireBuckets(), c.wire)
		if !defaultDraw && (table == 0 || !slices.Contains(channel.Alphabet(table), c.wire)) {
			t.Fatalf("%+v: neither a default draw nor an output of table %d", c, table)
		}
	}
	return sizes
}

func TestProvableRawUDP(t *testing.T) {
	env := newTestEnv(t, false, 0)
	sniffer := startSniffer(t, env.relayAddr)
	policy := newRecordingProvable(t)
	cfg := env.cfg
	cfg.Endpoint = sniffer.addr().String()
	cfg.SizePolicy = policy
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for range 20 {
		for _, size := range []int{40, 300, 700, 1280} {
			assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", size)
		}
	}
	chosen := policy.check(t)
	// On raw UDP the envelope is the datagram: every client datagram on the
	// wire is one of the sizes the policy chose.
	for _, size := range sniffer.sizes() {
		if !slices.Contains(chosen, size) {
			t.Fatalf("a %d-byte client datagram the policy never chose", size)
		}
	}
	if s := policy.p.Stats(); s.Draws == 0 || s.Module {
		t.Fatalf("stats %+v", s)
	}
}

func TestProvableCarriers(t *testing.T) {
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		t.Run(carrier.String(), func(t *testing.T) {
			env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
			policy := newRecordingProvable(t)
			cfg := env.cfg
			cfg.Obfuscation = cover.Balanced
			cfg.Carriers = []Carrier{carrier}
			cfg.SizePolicy = policy
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
			app, _ := itestConnect(t, env, client)
			itestEcho(t, ctx, app.dial(t, ctx), 128<<10)
			policy.check(t)
			itestOpenUntilEnd(t, client)
		})
	}
}

// drawFloor is the least default draw: the smallest bucket in
// [minWire, limit], or minWire when none lies there.
func drawFloor(minWire, limit int) int {
	for _, b := range cuventransport.WireBuckets() {
		if b >= minWire && b <= limit {
			return b
		}
	}
	return minWire
}
