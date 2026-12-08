//go:build fieldlab && advlab && linux

package speed

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/netpath"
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
func (c *ClientPaths) filter(pkt []byte, up bool, _ time.Time) (drop, reset bool) {
	loss := c.firstLoss.Load()
	if loss == 0 || len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false, false
	}
	side := pkt[12:16]
	if !up {
		side = pkt[16:20]
	}
	if [4]byte(side) != ClientAddr.As4() {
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

// Degrade makes the first path lose this share of its packets, both ways (0 restores it).
func (c *ClientPaths) Degrade(loss float64) {
	c.firstLoss.Store(uint32(math.Round(min(max(loss, 0), 1) * (1 << 16))))
}

// MoveRoute makes the second path the system's preferred one: new unbound sockets use it; a socket holding the
// first path's address stays there while that path exists.
func (c *ClientPaths) MoveRoute() error {
	return run("ip", "-n", c.b.ClientNS, "route", "del", ServerAddr.String()+"/32", "dev", c.FirstDev, "table", "main")
}

// Kill ends the first path at once: every packet of it is dropped from now on (those already past the emulated
// link still arrive, within its one-way delay), then its address and link go, so sockets on it fail as on a phone
// that left the Wi-Fi network.
func (c *ClientPaths) Kill() error {
	c.Degrade(1)
	for _, args := range [][]string{
		{"ip", "-n", c.b.ClientNS, "addr", "flush", "dev", c.FirstDev},
		{"ip", "-n", c.b.ClientNS, "link", "set", c.FirstDev, "down"},
	} {
		if err := run(args...); err != nil {
			return err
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

// handoverExtra runs the prototypes' control verbs (none yet).
func handoverExtra(_ *mobile.Engine, f []string) error {
	return fmt.Errorf("handover control: unknown verb %q", f[0])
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
