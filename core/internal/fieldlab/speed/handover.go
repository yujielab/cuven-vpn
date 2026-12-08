//go:build fieldlab && advlab && linux

package speed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The handover cell (R18 robustness, sub-track handover): the client namespace gets a second interface with its
// own address and its own emulated path to the same server, as a phone has Wi-Fi and cellular at once. The first
// path (the bridge's own) is the primary: the main routing table prefers it. Each address also has its own table
// (a rule "from <address>"), so a socket bound to one address or interface keeps using that path while it exists:
// iOS's scoped routing. A handover is then a sequence of three events on a running tunnel:
//
//   - Degrade: the first path starts losing packets (a walk away from the access point);
//   - MoveRoute: the system prefers the second path (new unbound sockets use it; bound ones stay);
//   - Kill: the first path is gone (its address and link removed; everything still addressed to it is dropped).
//
// Break-before-make is Kill and MoveRoute at once; make-before-break is Degrade, then MoveRoute, then Kill.

// SecondAddr is the client namespace's address on the second path.
var SecondAddr = netip.MustParseAddr("10.201.1.1")

// secondPath is the bridge's side of the second path's downlink.
type secondPath struct {
	addr  [4]byte
	link  *emulate.Link
	queue chan queued
}

func (sp *secondPath) takes(pkt []byte) bool {
	return len(pkt) >= 20 && pkt[0]>>4 == 4 && [4]byte(pkt[16:20]) == sp.addr
}

func (sp *secondPath) deliver(b *Bridge, now time.Time, p emulate.Packet, pkt []byte) {
	at, reason := sp.link.Process(now, p)
	if reason != emulate.Delivered {
		return
	}
	select {
	case sp.queue <- queued{at: at, data: append((*packetPool.Get().(*[]byte))[:0], pkt...)}:
	default:
		b.health.overflow.Add(1)
	}
}

// ClientPaths is a bridge with two client paths.
type ClientPaths struct {
	b *Bridge
	// FirstDev and SecondDev are the client namespace's two interfaces; FirstIndex and SecondIndex their indexes.
	FirstDev, SecondDev     string
	FirstIndex, SecondIndex int
	Second                  Path

	// firstLoss is the share of the first path's packets dropped, in units of 1/65536 (65536: all).
	firstLoss atomic.Uint32
	draws     atomic.Uint64
	seed      uint64
	// FirstDropped counts the first path's packets the events dropped.
	FirstDropped atomic.Uint64
	// SecondBytes and SecondPackets count what crossed the bridge with the second path's client address, by
	// direction (0 up, 1 down), before the emulated link: what a standby path costs on the wire.
	SecondBytes, SecondPackets [2]atomic.Uint64
	// police is the degraded first path's rate limit: a token bucket per direction (drop over rate), nil when none.
	police atomic.Pointer[[2]bucket]
}

// bucket is a token-bucket policer.
type bucket struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
}

func (k *bucket) pass(n int, now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.last.IsZero() {
		k.tokens = min(k.burst, k.tokens+now.Sub(k.last).Seconds()*k.rate)
	}
	k.last = now
	if k.tokens < float64(n) {
		return false
	}
	k.tokens -= float64(n)
	return true
}

// AddClientPath gives the client namespace a second interface (SecondAddr) whose packets cross path to the same
// server, and installs the cell's routing. It also installs the bridge's Filter (the events use it).
func (b *Bridge) AddClientPath(path Path, seed uint64) (*ClientPaths, error) {
	if b.second.Load() != nil {
		return nil, fmt.Errorf("the bridge already has a second client path")
	}
	name := strings.TrimSuffix(strings.TrimPrefix(b.ClientNS, "fl-"), "-c")
	c := &ClientPaths{b: b, FirstDev: "flc" + name, SecondDev: "fld" + name, Second: path, seed: seed}
	f, err := tunFile(c.SecondDev)
	if err != nil {
		return nil, err
	}
	b.files = append(b.files, f)
	ns, first, second, server := b.ClientNS, ClientAddr.String(), SecondAddr.String(), ServerAddr.String()+"/32"
	for _, args := range [][]string{
		{"ip", "link", "set", c.SecondDev, "netns", ns},
		{"ip", "-n", ns, "link", "set", c.SecondDev, "mtu", fmt.Sprint(pathMTU(path)), "up"},
		{"ip", "-n", ns, "addr", "add", second + "/32", "dev", c.SecondDev},
		// The main table prefers the first path (metric 0); the second is the fallback.
		{"ip", "-n", ns, "route", "add", server, "dev", c.SecondDev, "metric", "100", "src", second},
		// Scoped routing: a socket holding one path's address keeps that path.
		{"ip", "-n", ns, "route", "add", server, "dev", c.FirstDev, "table", "101"},
		{"ip", "-n", ns, "rule", "add", "from", first, "lookup", "101"},
		{"ip", "-n", ns, "route", "add", server, "dev", c.SecondDev, "table", "102"},
		{"ip", "-n", ns, "rule", "add", "from", second, "lookup", "102"},
		// The server's answers to the second address arrive on the second interface while the first is preferred.
		{"ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0",
			"net.ipv4.conf." + c.FirstDev + ".rp_filter=0", "net.ipv4.conf." + c.SecondDev + ".rp_filter=0"},
		{"ip", "-n", b.ServerNS, "route", "add", second + "/32", "dev", "fls" + name},
	} {
		if err := run(args...); err != nil {
			return nil, err
		}
	}
	if c.FirstIndex, err = interfaceIndex(ns, c.FirstDev); err != nil {
		return nil, err
	}
	if c.SecondIndex, err = interfaceIndex(ns, c.SecondDev); err != nil {
		return nil, err
	}
	sp := &secondPath{addr: SecondAddr.As4(), link: emulate.NewLink(path.Down, seed^0x9e3779b9), queue: make(chan queued, 1<<16)}
	b.wg.Go(func() { b.pace(b.ctx, sp.queue, f, false) })
	context.AfterFunc(b.ctx, func() { close(sp.queue) })
	b.second.Store(sp)
	b.forward(b.ctx, f, b.serverTUN, emulate.NewLink(path.Up, seed^0x7f4a7c15), true)
	b.SetFilter(c.filter)
	return c, nil
}

func interfaceIndex(ns, dev string) (int, error) {
	out, err := exec.Command("ip", "-n", ns, "-o", "link", "show", "dev", dev).Output()
	if err != nil {
		return 0, fmt.Errorf("ip link show %s: %v", dev, err)
	}
	n, _, _ := strings.Cut(string(out), ":")
	return strconv.Atoi(strings.TrimSpace(n))
}

// filter drops the first path's share of packets: those whose client-side address is the first path's.
func (c *ClientPaths) filter(pkt []byte, up bool, now time.Time) (drop, reset bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false, false
	}
	side := pkt[12:16]
	if !up {
		side = pkt[16:20]
	}
	if [4]byte(side) == SecondAddr.As4() {
		c.SecondBytes[dir(up)].Add(uint64(len(pkt)))
		c.SecondPackets[dir(up)].Add(1)
		return false, false
	}
	loss := c.firstLoss.Load()
	police := c.police.Load()
	if (loss == 0 && police == nil) || [4]byte(side) != ClientAddr.As4() {
		return false, false
	}
	if police != nil && !police[dir(up)].pass(len(pkt), now) {
		c.FirstDropped.Add(1)
		return true, false
	}
	if loss == 0 {
		return false, false
	}
	if loss < 1<<16 {
		// splitmix64 of a counter: repeatable for a seed up to the interleaving of the two directions.
		z := c.seed + c.draws.Add(1)*0x9e3779b97f4a7c15
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		if uint32((z^(z>>31))&0xffff) >= loss {
			return false, false
		}
	}
	c.FirstDropped.Add(1)
	return true, false
}

// Degrade makes the first path lose this share of its packets, both ways, after a policer at rateBps each way
// (0: no rate limit; a 15 kB burst): Wi-Fi at the edge of its range, where the rate falls and frames are lost past
// the retry limit. Degrade(0, 0) restores the path.
func (c *ClientPaths) Degrade(loss float64, rateBps int64) {
	if rateBps > 0 {
		k := func() bucket { return bucket{rate: float64(rateBps) / 8, burst: 15000, tokens: 15000} }
		c.police.Store(&[2]bucket{k(), k()})
	} else {
		c.police.Store(nil)
	}
	c.firstLoss.Store(uint32(math.Round(min(max(loss, 0), 1) * (1 << 16))))
}

// MoveRoute makes the second path the system's preferred one: new unbound sockets use it; a socket holding the
// first path's address stays there while that path exists.
func (c *ClientPaths) MoveRoute() error {
	out, err := c.b.Command(c.b.ClientNS, "ip", "route", "del", ServerAddr.String()+"/32", "dev", c.FirstDev, "table", "main").CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip route del: %v: %s", err, out)
	}
	return nil
}

// Kill ends the first path at once: every packet of it is dropped from now on (those already past the emulated
// link still arrive, within its one-way delay), then its address and link go, so sockets on it fail as on a phone
// that left the Wi-Fi network.
func (c *ClientPaths) Kill() error {
	c.Degrade(1, 0)
	// On the rows' CPUs (Command), so the tools do not take the bridge's pacers' CPUs.
	for _, args := range [][]string{
		{"addr", "flush", "dev", c.FirstDev},
		{"link", "set", c.FirstDev, "down"},
	} {
		if out, err := c.b.Command(c.b.ClientNS, "ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %v: %v: %s", args, err, out)
		}
	}
	return nil
}

// HandoverControlEnv names the Solomon role's control socket (a Unix datagram socket path) for a handover row;
// HandoverPathEnv the path the engine is told before it starts, "dev,index,type,flags".
const (
	HandoverControlEnv = "CUVEN_FIELDLAB_HANDOVER_CTL"
	HandoverPathEnv    = "CUVEN_FIELDLAB_HANDOVER_PATH"
)

// handoverBefore tells the engine its first path before it starts, as the app does (NWPathMonitor's first update
// precedes the start), and makes the carrier sockets bind to the reported interface, as on iOS.
func handoverBefore(e *mobile.Engine) error {
	spec := os.Getenv(HandoverPathEnv)
	if spec == "" {
		return nil
	}
	netpath.LabBindInterfaces(true)
	if mode, _ := strconv.Atoi(os.Getenv(HandoverWarmEnv)); mode != 0 {
		wg.EnableWarmStandby(mode)
	}
	if os.Getenv(HandoverYieldEnv) == "1" {
		wg.EnableStallYield(true)
	}
	if os.Getenv(HandoverOrderedEnv) == "1" {
		wg.EnableOrderedRetransmit(true)
	}
	if os.Getenv(HandoverEagerEnv) == "1" {
		wg.EnableEagerMigration(true)
	}
	return handoverCommand(e, "net "+strings.ReplaceAll(spec, ",", " "))
}

// handoverCommand runs one control line: "net <dev> <index> <type> <flags>" is Engine.NetworkChanged with an
// available path; "down" reports no usable path; other verbs go to handoverExtra (the prototypes' switches).
func handoverCommand(e *mobile.Engine, line string) error {
	f := strings.Fields(line)
	if len(f) == 0 {
		return nil
	}
	switch f[0] {
	case "net":
		if len(f) != 5 {
			return fmt.Errorf("handover control: %q", line)
		}
		var n [3]int64
		for i := range n {
			v, err := strconv.ParseInt(f[2+i], 10, 64)
			if err != nil {
				return fmt.Errorf("handover control: %q: %v", line, err)
			}
			n[i] = v
		}
		e.NetworkChanged(true, f[1], n[0], n[1], n[2])
	case "down":
		e.NetworkChanged(false, "", 0, 0, 0)
	default:
		return handoverExtra(e, f)
	}
	return nil
}

// handoverControl serves the control socket until the process ends.
func handoverControl(e *mobile.Engine) {
	path := os.Getenv(HandoverControlEnv)
	if path == "" {
		return
	}
	_ = os.Remove(path)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		fmt.Fprintln(os.Stderr, "fieldlab solomon: handover control:", err)
		return
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if err := handoverCommand(e, string(buf[:n])); err != nil {
				fmt.Fprintln(os.Stderr, "fieldlab solomon:", err)
			}
		}
	}()
}

// HandoverSend sends one control line to the Solomon role listening at path.
func HandoverSend(path, line string) error {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(line))
	return err
}

// timeline is the "timeline" job: one bulk download for Warm+Measure whose received bytes are counted per Bucket
// from the first request byte on. A connection that fails does not end the job: the samples after it are zero and
// DiedAt says when, so the orchestrator sees whether the transfer survived an event it timed itself.
func timeline(ctx context.Context, job Job) (Result, error) {
	c, err := dial(ctx, job, OriginBulk)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := io.WriteString(c, "DOWN\n"); err != nil {
		return Result{}, err
	}
	bucket := job.Bucket
	if bucket <= 0 {
		bucket = 10 * time.Millisecond
	}
	span := job.Warm + job.Measure
	samples := make([]atomic.Int64, int(span/bucket)+1)
	begin := time.Now()
	var died atomic.Int64
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := c.Read(buf)
			if i := int(time.Since(begin) / bucket); n > 0 && i < len(samples) {
				samples[i].Add(int64(n))
			}
			if err != nil {
				died.CompareAndSwap(0, time.Now().UnixNano())
				return
			}
		}
	}()
	select {
	case <-time.After(span):
	case <-ctx.Done():
	}
	end := time.Now()
	r := Result{End: end.UnixNano(), Seconds: end.Sub(begin).Seconds(), Begin: begin.UnixNano(), BucketNs: int64(bucket)}
	if d := died.Load(); d != 0 && d < end.UnixNano() {
		r.DiedAt = d
	}
	r.Samples = make([]int64, len(samples))
	for i := range samples {
		r.Samples[i] = samples[i].Load()
		r.Bytes += r.Samples[i]
	}
	return r, nil
}

// HandoverWarmEnv is the R18 warm standby mode for a handover row's client (wg.EnableWarmStandby: 1 on risk, 2
// always); unset or 0 leaves it off.
const HandoverWarmEnv = "CUVEN_WARM_STANDBY"

// HandoverClientStats is what the "stats" control verb writes: the prototypes' counters and the carrier's moves.
type HandoverClientStats struct {
	Warm                              wg.WarmStats
	Yield                             wg.StallYieldStats
	Carrier                           string
	PathMigrations, CarrierReconnects int64
}

// HandoverYieldEnv turns on wg.EnableStallYield for a handover row's client ("1"); HandoverOrderedEnv
// wg.EnableOrderedRetransmit (the relay's side is its -ordered-retransmit flag).
const (
	HandoverYieldEnv   = "CUVEN_STALL_YIELD"
	HandoverOrderedEnv = "CUVEN_ORDERED_RETRANSMIT"
	// HandoverEagerEnv turns on wg.EnableEagerMigration (the relay's side is its -eager-migration flag).
	HandoverEagerEnv = "CUVEN_EAGER_MIGRATION"
)

// handoverExtra runs the prototypes' control verbs: "standby <dev> <index> <type> <flags>" names the standby path
// (the warm standby prototype, wg/carriers_warm.go).
func handoverExtra(e *mobile.Engine, f []string) error {
	if f[0] == "stats" && len(f) == 2 {
		// The prototypes' counters and the carrier in use, written to the named file for the runner.
		st := e.Stats()
		b, err := json.Marshal(HandoverClientStats{Warm: wg.ReadWarmStats(), Yield: wg.ReadStallYieldStats(),
			Carrier: st.Carrier, PathMigrations: st.PathMigrations, CarrierReconnects: st.CarrierReconnects})
		if err != nil {
			return err
		}
		if err := os.WriteFile(f[1]+".tmp", b, 0o644); err != nil {
			return err
		}
		return os.Rename(f[1]+".tmp", f[1])
	}
	if f[0] != "standby" || len(f) != 5 {
		return fmt.Errorf("handover control: unknown verb %q", f[0])
	}
	var n [3]int64
	for i := range n {
		v, err := strconv.ParseInt(f[2+i], 10, 64)
		if err != nil {
			return fmt.Errorf("handover control: %v", err)
		}
		n[i] = v
	}
	if !e.LabSetStandbyPath(true, f[1], n[0], n[1], n[2]) {
		return fmt.Errorf("handover control: the engine took no standby path")
	}
	return nil
}

// train is the "train" job: a new connection to the origin every Bucket for Measure, each answered by one PING
// round trip within Deadline2. Result.Samples holds each attempt's latency in microseconds from its own start
// (-1: no answer), attempt i starting at Begin + i·Bucket.
func train(ctx context.Context, job Job) (Result, error) {
	every := job.Bucket
	if every <= 0 {
		every = 25 * time.Millisecond
	}
	n := int(job.Measure / every)
	lat := make([]atomic.Int64, n)
	begin := time.Now()
	done := make(chan struct{}, n)
	for i := range n {
		lat[i].Store(-1)
		go func() {
			defer func() { done <- struct{}{} }()
			start := begin.Add(time.Duration(i) * every)
			time.Sleep(time.Until(start))
			actx, cancel := context.WithTimeout(ctx, job.Attempt)
			defer cancel()
			c, err := dial(actx, job, OriginBase)
			if err != nil {
				return
			}
			defer c.Close()
			stop := context.AfterFunc(actx, func() { _ = c.Close() })
			defer stop()
			if _, err := io.WriteString(c, "PING\np"); err != nil {
				return
			}
			var b [1]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return
			}
			lat[i].Store(int64(time.Since(start) / time.Microsecond))
		}()
	}
	for range n {
		<-done
	}
	r := Result{End: time.Now().UnixNano(), Begin: begin.UnixNano(), BucketNs: int64(every), Samples: make([]int64, n)}
	for i := range lat {
		r.Samples[i] = lat[i].Load()
	}
	return r, nil
}

// StallEvent is one bridge stall (an episode of delivery lag above LateLag): when it began, in which direction and
// how late its first packet was. The handover runner quotes them in a void run's reason, to tell a host stall from
// something the events caused.
type StallEvent struct {
	At  time.Time
	Up  bool
	Lag time.Duration
}

var stallLog struct {
	mu     sync.Mutex
	events []StallEvent
}

func (h *health) noteStall(up bool, d time.Duration) {
	stallLog.mu.Lock()
	if len(stallLog.events) < 256 {
		stallLog.events = append(stallLog.events, StallEvent{At: time.Now(), Up: up, Lag: d})
	}
	stallLog.mu.Unlock()
}

// TakeStalls returns the stalls noted since the last call (process-wide: one bridge runs at a time).
func TakeStalls() []StallEvent {
	stallLog.mu.Lock()
	defer stallLog.mu.Unlock()
	ev := stallLog.events
	stallLog.events = nil
	return ev
}
