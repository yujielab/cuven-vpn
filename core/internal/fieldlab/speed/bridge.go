//go:build fieldlab && advlab && linux

// Package speed is DESIGN18 §2.1's speed cells: page load, connect time, working latency (RPM) and bulk goodput,
// for Solomon and the field, over the same emulated paths. Everything here is lab-only (build tag fieldlab), runs in
// session containers as root, and is never linked into the app.
//
// The path is a userspace netem: this container's kernel has netns, veth and TUN but no netem qdisc, so two network
// namespaces ("client" and "server") each get a TUN device and one process moves every packet between them through
// advlab/emulate links, one per direction. Every protocol then runs as real processes on real kernel TCP and UDP
// across the same path, the TCP carrier included.
package speed

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// Path is fieldlab's one path type: Up is client to server, Down the reverse; MTU (0: 1500) is the largest packet.
type Path = fieldlab.Path

func pathMTU(p Path) int {
	if p.MTU > 0 {
		return p.MTU
	}
	return bridgeMTU
}

// Filter sees every packet before the emulated link, in either direction (up is client to server), and may drop
// it, or drop it and answer the sender with a TCP reset (reset applies to TCP packets only; others are just
// dropped). It runs on the bridge's reader goroutines and must not block. A nil Filter passes everything.
type Filter func(pkt []byte, up bool, now time.Time) (drop, reset bool)

// Addresses on the emulated wire. The client namespace holds ClientAddr, the server namespace ServerAddr.
var (
	ClientAddr = netip.MustParseAddr("10.201.0.1")
	ServerAddr = netip.MustParseAddr("10.201.0.2")
)

// bridgeMTU is the TUN MTU on both ends: an Ethernet path.
const bridgeMTU = 1500

// Bridge is a running path between two namespaces.
type Bridge struct {
	ClientNS, ServerNS string
	// Path is the path the bridge emulates (rows such as Hysteria 2 Brutal read its rate: Path.UpMbps, DownMbps).
	Path     Path
	Up, Down *emulate.Link

	// health counts what the bridge itself did wrong: packets it dropped because its own queue was full, and how
	// late it delivered packets against the link's schedule.
	health health
	// filter is the optional Filter (SetFilter).
	filter atomic.Pointer[Filter]
	// firstUp is the time of the first client-to-server packet after ArmFirstUp (0: not seen or not armed).
	firstUp atomic.Int64
	armedUp atomic.Bool

	cancel  context.CancelFunc
	wg      sync.WaitGroup
	files   []*os.File
	cleanup []func()
}

// StartBridge creates the namespaces and the TUN pair for path and starts moving packets. name must be short and
// unique among running bridges; seed makes the links' random draws repeatable.
func StartBridge(name string, path Path, seed uint64) (b *Bridge, err error) {
	b = &Bridge{ClientNS: "fl-" + name + "-c", ServerNS: "fl-" + name + "-s", Path: path}
	defer func() {
		if err != nil {
			b.Close()
		}
	}()
	for _, ns := range []string{b.ClientNS, b.ServerNS} {
		_ = run("ip", "netns", "del", ns)
		if err := run("ip", "netns", "add", ns); err != nil {
			return nil, err
		}
		ns := ns
		b.cleanup = append(b.cleanup, func() { _ = run("ip", "netns", "del", ns) })
		if err := run("ip", "-n", ns, "link", "set", "lo", "up"); err != nil {
			return nil, err
		}
		// No TCP metrics cached per destination across runs (RTT, cwnd hints): each run starts cold.
		if err := run("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.tcp_no_metrics_save=1"); err != nil {
			return nil, err
		}
	}
	// The client's own link has the path MTU (its kernel clamps TCP's MSS to it, and fragments or refuses larger
	// datagrams); the server's is Ethernet's, so a server packet above the path MTU is dropped with no ICMP: a black
	// hole, as on a narrow access link behind a filtering middlebox.
	client, err := b.tun("flc"+name, b.ClientNS, ClientAddr, ServerAddr, pathMTU(path))
	if err != nil {
		return nil, err
	}
	server, err := b.tun("fls"+name, b.ServerNS, ServerAddr, ClientAddr, bridgeMTU)
	if err != nil {
		return nil, err
	}
	b.Up, b.Down = emulate.NewLink(path.Up, seed), emulate.NewLink(path.Down, seed^0x5bd1e995)
	// Two spare Ps: the pacing goroutines, waking from a sleep or a preemption, never wait for one.
	reservePs.Do(func() { runtime.GOMAXPROCS(runtime.NumCPU() + 2) })
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	b.forward(ctx, client, server, b.Up, true)
	b.forward(ctx, server, client, b.Down, false)
	return b, nil
}

// tun opens a TUN device in this namespace, moves it into ns and gives it local and mtu, with a route to peer.
func (b *Bridge) tun(dev, ns string, local, peer netip.Addr, mtu int) (*os.File, error) {
	f, err := tunFile(dev)
	if err != nil {
		return nil, err
	}
	b.files = append(b.files, f)
	for _, args := range [][]string{
		{"ip", "link", "set", dev, "netns", ns},
		{"ip", "-n", ns, "link", "set", dev, "mtu", fmt.Sprint(mtu), "up"},
		{"ip", "-n", ns, "addr", "add", local.String() + "/32", "dev", dev},
		{"ip", "-n", ns, "route", "add", peer.String() + "/32", "dev", dev},
	} {
		if err := run(args...); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// forward moves packets read from in through link to out, each at its arrival time. up says which end opened
// a flow (the client namespace's end, for the emulate.Flow orientation).
func (b *Bridge) forward(ctx context.Context, in, out *os.File, link *emulate.Link, up bool) {
	type queued struct {
		at   time.Time
		data []byte
	}
	queue := make(chan queued, 1<<16)
	b.wg.Go(func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := in.Read(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
					close(queue)
					return
				}
				continue
			}
			p, ok := packetOf(buf[:n], up)
			if !ok {
				continue
			}
			now := time.Now()
			b.health.size(up, n)
			if n > pathMTU(b.Path) {
				b.health.oversize.Add(1)
				continue
			}
			if f := b.filter.Load(); f != nil {
				if drop, reset := (*f)(buf[:n], up, now); drop {
					b.health.filtered.Add(1)
					if reset {
						if rst := tcpReset(buf[:n]); rst != nil {
							_, _ = in.Write(rst)
						}
					}
					continue
				}
			}
			if up {
				b.noteFirstUp(now)
			}
			at, reason := link.Process(now, p)
			if reason != emulate.Delivered {
				continue
			}
			select {
			case queue <- queued{at: at, data: append((*packetPool.Get().(*[]byte))[:0], buf[:n]...)}:
			default: // the bridge itself is overloaded: never block the reader, but count it (a run with any is void)
				b.health.overflow.Add(1)
			}
		}
	})
	b.wg.Go(func() {
		// Pace with nanosleep, then spin the last spinMargin. Not on a locked OS thread, and through the runtime's
		// syscall path: a goroutine that runs for 10 ms without blocking is preempted, and a preempted goroutine
		// locked to its thread waits for another thread to hand it back, which under load took 5–12 ms (measured,
		// instrumented: the gap was in the spin, with no receive, sleep or write behind it). The process has two
		// spare Ps (reservePs), so a pacing goroutine waking from its sleep finds one at once.
		for q := range queue {
			// Sleep to spinMargin before the delivery, then spin: a sleeping thread can wake a few hundred µs late
			// on a loaded host, which at 20 Mbit/s (a packet every ≈ 0.6 ms) is every packet.
			for {
				wait := time.Until(q.at)
				if wait <= 0 || ctx.Err() != nil {
					break
				}
				if wait > spinMargin {
					ts := unix.NsecToTimespec(int64(wait - spinMargin))
					_ = unix.Nanosleep(&ts, nil)
				}
			}
			if ctx.Err() != nil {
				return
			}
			_, _ = out.Write(q.data)
			data := q.data
			packetPool.Put(&data)
			b.health.lag(up, time.Since(q.at))
		}
	})
}

var reservePs sync.Once

// packetPool holds packet copies between the reader and the pacing thread: a fresh allocation per packet (≈ 12 MB/s
// at 100 Mbit/s, with ≈ 800 in flight per direction at 200 ms) made the garbage collector stall delivery by 5 ms
// and more a few times per run.
var packetPool = sync.Pool{New: func() any { b := make([]byte, 0, bridgeMTU); return &b }}

// packetOf is what the link sees of one IP packet. up orients the flow: the client namespace's end is the client.
func packetOf(b []byte, up bool) (emulate.Packet, bool) {
	var src, dst netip.Addr
	var proto byte
	var l4 []byte
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return emulate.Packet{}, false
		}
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		proto, l4 = b[9], b[ihl:]
	case len(b) >= 40 && b[0]>>4 == 6:
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		proto, l4 = b[6], b[40:]
	default:
		return emulate.Packet{}, false
	}
	p := emulate.Packet{Size: len(b)}
	var sport, dport uint16
	if len(l4) >= 4 {
		sport, dport = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	}
	switch proto {
	case unix.IPPROTO_TCP:
		p.Flow.Proto = emulate.TCP
	case unix.IPPROTO_UDP:
		p.Flow.Proto = emulate.UDP
		if len(l4) > 8 {
			p.QUIC, p.QUICLong = emulate.QUICClassifier(l4[8:])
		}
	}
	a, z := netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)
	if up {
		p.Flow.Client, p.Flow.Server = a, z
	} else {
		p.Flow.Client, p.Flow.Server = z, a
	}
	return p, true
}

// Command returns cmd run inside ns.
func (b *Bridge) Command(ns string, name string, args ...string) *exec.Cmd {
	cmd := exec.Command("ip", append([]string{"netns", "exec", ns, name}, args...)...)
	cmd.Env = CleanEnv()
	return cmd
}

// Close stops the bridge and removes its namespaces.
func (b *Bridge) Close() {
	if b.cancel != nil {
		b.cancel()
	}
	for _, f := range b.files {
		_ = f.Close()
	}
	b.wg.Wait()
	for i := len(b.cleanup) - 1; i >= 0; i-- {
		b.cleanup[i]()
	}
}

func run(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tunFile creates a TUN device (IFF_TUN | IFF_NO_PI) in the calling process's namespace and returns it as a
// non-blocking file on the runtime poller.
func tunFile(dev string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open tun: %w", err)
	}
	var req [unix.IFNAMSIZ + 64]byte
	copy(req[:unix.IFNAMSIZ-1], dev)
	binary.NativeEndian.PutUint16(req[unix.IFNAMSIZ:], unix.IFF_TUN|unix.IFF_NO_PI)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req[0]))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", dev, errno)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), dev), nil
}

// MaxLagP99 is the bound on the bridge's own delivery lag (actual − scheduled delivery) at the 99th percentile: a
// run above it measured the bridge, not the path, and is void. Measured with the current pacing: p99 50–100 µs at
// 20 and 100 Mbit/s, 20 to 200 ms.
const MaxLagP99 = 500 * time.Microsecond

// spinMargin is how long before a delivery the pacing thread stops sleeping and spins.
const spinMargin = 300 * time.Microsecond

// minLagPackets is the run size from which the p99 bound applies: in a run of a few packets (a connect) the p99 is
// the worst single packet, typically the first after idle, when the pacing thread wakes from a channel receive.
// MaxLag bounds every run.
// A run is also void when any packet is more than MaxLag late, or when it has more than one stall (an episode of
// lag above LateLag) per StallEvery of its span, plus one. A stall delays every packet queued behind it (≈ 80 at
// 100 Mbit/s), so stalls are counted as episodes, not as a share of packets. With the current pacing they are rare
// (about one run in a dozen), and a void run is rerun.
const (
	minLagPackets = 1000
	MaxLag        = 50 * time.Millisecond
	LateLag       = 5 * time.Millisecond
	StallEvery    = 10 * time.Second
)

// lagStep is the histogram's resolution; the last bucket holds everything from lagBuckets-1 steps up.
const (
	lagStep    = 25 * time.Microsecond
	lagBuckets = 400 // 10 ms
)

// health is the bridge's own error: overflow drops and a histogram of delivery lag.
type health struct {
	overflow atomic.Uint64
	// oversize counts packets above the path MTU (dropped); filtered those a Filter dropped; maxUp and maxDown the
	// largest packets seen.
	oversize, filtered atomic.Uint64
	// late and overMax count lags above LateLag and MaxLag exactly; maxLag is the largest lag seen, in ns.
	late, overMax atomic.Uint64
	maxLag        atomic.Int64
	// stalls counts episodes of lag above LateLag; inStall is whether each direction's last packet was in one.
	stalls         atomic.Uint64
	inStall        [2]atomic.Bool
	maxUp, maxDown atomic.Int64
	buckets        [lagBuckets]atomic.Uint64 // bucket i: lag in [i, i+1) steps
}

func (h *health) size(up bool, n int) {
	m := &h.maxDown
	if up {
		m = &h.maxUp
	}
	for v := m.Load(); int64(n) > v && !m.CompareAndSwap(v, int64(n)); v = m.Load() {
	}
}

func (h *health) lag(up bool, d time.Duration) {
	h.buckets[min(int(max(d, 0)/lagStep), lagBuckets-1)].Add(1)
	// The histogram stops at lagBuckets steps, so the large lags are counted apart, exactly. A stall is an episode:
	// the first late packet after an on-time one (a host stall delays every packet queued behind it).
	if d > LateLag {
		h.late.Add(1)
		if !h.inStall[dir(up)].Swap(true) {
			h.stalls.Add(1)
		}
	} else {
		h.inStall[dir(up)].Store(false)
	}
	if d > MaxLag {
		h.overMax.Add(1)
	}
	for v := h.maxLag.Load(); int64(d) > v && !h.maxLag.CompareAndSwap(v, int64(d)); v = h.maxLag.Load() {
	}
}

// Health is a snapshot of the bridge's own error since the bridge started.
type Health struct {
	// Overflow counts packets the bridge dropped because its own queue was full (any voids a run).
	Overflow uint64
	// Oversize counts packets above the path MTU, dropped; Filtered those the Filter dropped.
	Oversize, Filtered uint64
	// Late and OverMax count packets delivered more than LateLag and MaxLag late (exact, beyond the histogram);
	// Stalls the episodes of lag above LateLag.
	Late, OverMax, Stalls uint64
	// At is when the snapshot was taken; after Since, Span is the time between the two snapshots.
	At   time.Time
	Span time.Duration
	// LargestLag is the largest lag seen since the bridge started (not differenced by Since).
	LargestLag time.Duration
	// MaxUp and MaxDown are the largest packets seen since the bridge started (not differenced by Since).
	MaxUp, MaxDown int
	// Buckets is the delivery-lag histogram, lagStep wide each.
	Buckets [lagBuckets]uint64
}

// Health returns the bridge's counters now.
func (b *Bridge) Health() Health {
	var h Health
	h.Overflow = b.health.overflow.Load()
	h.Oversize, h.Filtered = b.health.oversize.Load(), b.health.filtered.Load()
	h.Late, h.OverMax, h.Stalls = b.health.late.Load(), b.health.overMax.Load(), b.health.stalls.Load()
	h.At = time.Now()
	h.LargestLag = time.Duration(b.health.maxLag.Load())
	h.MaxUp, h.MaxDown = int(b.health.maxUp.Load()), int(b.health.maxDown.Load())
	for i := range h.Buckets {
		h.Buckets[i] = b.health.buckets[i].Load()
	}
	return h
}

// Since is the counters accumulated after before.
func (h Health) Since(before Health) Health {
	d := Health{Overflow: h.Overflow - before.Overflow, Oversize: h.Oversize - before.Oversize,
		Filtered: h.Filtered - before.Filtered, MaxUp: h.MaxUp, MaxDown: h.MaxDown,
		Late: h.Late - before.Late, OverMax: h.OverMax - before.OverMax, Stalls: h.Stalls - before.Stalls,
		LargestLag: h.LargestLag, At: h.At, Span: h.At.Sub(before.At)}
	for i := range d.Buckets {
		d.Buckets[i] = h.Buckets[i] - before.Buckets[i]
	}
	return d
}

// Packets is the number of packets delivered.
func (h Health) Packets() uint64 {
	var n uint64
	for _, c := range h.Buckets {
		n += c
	}
	return n
}

// LagQuantile is an upper bound on the q-quantile of the delivery lag (the top of its histogram bucket).
func (h Health) LagQuantile(q float64) time.Duration {
	total := h.Packets()
	if total == 0 {
		return 0
	}
	want := uint64(math.Ceil(q * float64(total)))
	var seen uint64
	for i, c := range h.Buckets {
		seen += c
		if seen >= want {
			return time.Duration(i+1) * lagStep
		}
	}
	return lagBuckets * lagStep
}

// Void reports why a run with this health measured the bridge rather than the path, or "".
func (h Health) Void() string {
	if h.Overflow > 0 {
		return fmt.Sprintf("bridge queue overflow (%d packets)", h.Overflow)
	}
	if n := h.Packets(); n >= minLagPackets {
		if p99 := h.LagQuantile(0.99); p99 > MaxLagP99 {
			return fmt.Sprintf("bridge delivery lag p99 ≤ %v over %d packets exceeds %v", p99, n, MaxLagP99)
		}
	}
	if h.OverMax > 0 {
		return fmt.Sprintf("%d packets delivered more than %v late", h.OverMax, MaxLag)
	}
	if allowed := 1 + int(h.Span/StallEvery); int(h.Stalls) > allowed {
		return fmt.Sprintf("%d bridge stalls (lag > %v) in %v, more than one per %v", h.Stalls, LateLag, h.Span.Round(time.Second), StallEvery)
	}
	return ""
}

// ArmFirstUp makes the bridge record the time of the next client-to-server packet: the start of a cold connect
// on the wire, whatever the client did before it.
func (b *Bridge) ArmFirstUp() {
	b.firstUp.Store(0)
	b.armedUp.Store(true)
}

// FirstUp is the time ArmFirstUp's packet crossed, or the zero time.
func (b *Bridge) FirstUp() time.Time {
	if n := b.firstUp.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

func (b *Bridge) noteFirstUp(now time.Time) {
	if b.armedUp.Load() && b.armedUp.CompareAndSwap(true, false) {
		b.firstUp.Store(now.UnixNano())
	}
}

// MaxLag is an upper bound on the largest delivery lag (the top of the highest occupied histogram bucket).
func (h Health) MaxLag() time.Duration {
	for i := len(h.Buckets) - 1; i >= 0; i-- {
		if h.Buckets[i] > 0 {
			return time.Duration(i+1) * lagStep
		}
	}
	return 0
}

// SetFilter installs f (nil removes it). Set it before traffic flows for a clean first flight.
func (b *Bridge) SetFilter(f Filter) {
	if f == nil {
		b.filter.Store(nil)
		return
	}
	b.filter.Store(&f)
}

// tcpReset is the RST that answers pkt (RFC 9293 §3.10.7.1): to pkt's sender, from its destination; if pkt has
// ACK, SEQ = its ACK and no ACK flag; otherwise SEQ 0 and ACK = its SEQ + its length (+1 for SYN and FIN). It
// returns nil for anything but a TCP packet or for a RST.
func tcpReset(pkt []byte) []byte {
	var ipHdr, tcp []byte
	v4 := len(pkt) >= 20 && pkt[0]>>4 == 4
	switch {
	case v4:
		ihl := int(pkt[0]&0x0f) * 4
		if pkt[9] != unix.IPPROTO_TCP || len(pkt) < ihl+20 {
			return nil
		}
		ipHdr, tcp = pkt[:ihl], pkt[ihl:]
	case len(pkt) >= 60 && pkt[0]>>4 == 6 && pkt[6] == unix.IPPROTO_TCP:
		ipHdr, tcp = pkt[:40], pkt[40:]
	default:
		return nil
	}
	flags := tcp[13]
	if flags&0x04 != 0 { // never answer a RST
		return nil
	}
	dataOff := int(tcp[12]>>4) * 4
	payload := max(0, len(tcp)-dataOff)
	seq, ack := binary.BigEndian.Uint32(tcp[4:]), binary.BigEndian.Uint32(tcp[8:])
	out := make([]byte, 0, len(ipHdr)+20)
	r := make([]byte, 20)
	copy(r[0:2], tcp[2:4]) // source port: pkt's destination
	copy(r[2:4], tcp[0:2])
	r[12] = 5 << 4
	if flags&0x10 != 0 { // ACK
		binary.BigEndian.PutUint32(r[4:], ack)
		r[13] = 0x04
	} else {
		n := uint32(payload)
		if flags&0x02 != 0 {
			n++
		}
		if flags&0x01 != 0 {
			n++
		}
		binary.BigEndian.PutUint32(r[8:], seq+n)
		r[13] = 0x14 // RST, ACK
	}
	var pseudo []byte
	if v4 {
		h := make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, unix.IPPROTO_TCP
		binary.BigEndian.PutUint16(h[2:], 40)
		copy(h[12:16], ipHdr[16:20])
		copy(h[16:20], ipHdr[12:16])
		binary.BigEndian.PutUint16(h[10:], ^checksum(h, 0))
		pseudo = append(append(append([]byte{}, h[12:20]...), 0, unix.IPPROTO_TCP), 0, 20)
		out = append(out, h...)
	} else {
		h := make([]byte, 40)
		h[0], h[6], h[7] = 0x60, unix.IPPROTO_TCP, 64
		binary.BigEndian.PutUint16(h[4:], 20)
		copy(h[8:24], ipHdr[24:40])
		copy(h[24:40], ipHdr[8:24])
		pseudo = append(append([]byte{}, h[8:40]...), 0, 0, 0, 20, 0, 0, 0, unix.IPPROTO_TCP)
		out = append(out, h...)
	}
	binary.BigEndian.PutUint16(r[16:], ^checksum(r, sum(pseudo)))
	return append(out, r...)
}

func sum(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func checksum(b []byte, initial uint32) uint16 {
	s := initial + sum(b)
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// LagOver is the fraction of delivered packets whose lag may exceed d (counted by histogram bucket).
func (h Health) LagOver(d time.Duration) float64 {
	total := h.Packets()
	if total == 0 {
		return 0
	}
	var over uint64
	for i := min(int(d/lagStep), lagBuckets-1); i < lagBuckets; i++ {
		over += h.Buckets[i]
	}
	return float64(over) / float64(total)
}

// allowedSenders are the congestion controls a namespace default may be set to here: the container's
// net.ipv4.tcp_allowed_congestion_control is "reno bbr" and read-only, so cubic is available per socket only.
var allowedSenders = map[string]bool{"reno": true, "bbr": true}

// NamespaceSender is the namespace default used for sender: sender itself where allowed, otherwise reno (the
// allowed loss-based controller closest to cubic).
func NamespaceSender(sender string) string {
	if allowedSenders[sender] {
		return sender
	}
	return "reno"
}

// SetDefaultSender sets both namespaces' default TCP congestion control (every row's own TCP sockets use it) to
// NamespaceSender(sender) and returns it.
func (b *Bridge) SetDefaultSender(sender string) (string, error) {
	ns := NamespaceSender(sender)
	for _, n := range []string{b.ClientNS, b.ServerNS} {
		if err := run("ip", "netns", "exec", n, "sysctl", "-qw", "net.ipv4.tcp_congestion_control="+ns); err != nil {
			return "", err
		}
	}
	return ns, nil
}

func dir(up bool) int {
	if up {
		return 1
	}
	return 0
}
