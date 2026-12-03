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
)

// Path is one emulated path: Up is client to server, Down the reverse.
type Path struct {
	Name     string
	Up, Down emulate.Config
}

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
	client, err := b.tun("flc"+name, b.ClientNS, ClientAddr, ServerAddr)
	if err != nil {
		return nil, err
	}
	server, err := b.tun("fls"+name, b.ServerNS, ServerAddr, ClientAddr)
	if err != nil {
		return nil, err
	}
	b.Up, b.Down = emulate.NewLink(path.Up, seed), emulate.NewLink(path.Down, seed^0x5bd1e995)
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	b.forward(ctx, client, server, b.Up, true)
	b.forward(ctx, server, client, b.Down, false)
	return b, nil
}

// tun opens a TUN device in this namespace, moves it into ns and gives it local, with a route to peer.
func (b *Bridge) tun(dev, ns string, local, peer netip.Addr) (*os.File, error) {
	f, err := tunFile(dev)
	if err != nil {
		return nil, err
	}
	b.files = append(b.files, f)
	for _, args := range [][]string{
		{"ip", "link", "set", dev, "netns", ns},
		{"ip", "-n", ns, "link", "set", dev, "mtu", fmt.Sprint(bridgeMTU), "up"},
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
			if up {
				b.noteFirstUp(now)
			}
			at, reason := link.Process(now, p)
			if reason != emulate.Delivered {
				continue
			}
			select {
			case queue <- queued{at: at, data: append([]byte(nil), buf[:n]...)}:
			default: // the bridge itself is overloaded: never block the reader, but count it (a run with any is void)
				b.health.overflow.Add(1)
			}
		}
	})
	b.wg.Go(func() {
		// Pace on a dedicated OS thread with nanosleep and a 1 ns timer slack: Go's timers can wake up to about a
		// millisecond late, which at 100 Mbit/s releases several packets at once (measured: lag p99 > 1 ms).
		runtime.LockOSThread()
		_ = unix.Prctl(unix.PR_SET_TIMERSLACK, 1, 0, 0, 0)
		for q := range queue {
			for {
				wait := time.Until(q.at)
				if wait <= 0 || ctx.Err() != nil {
					break
				}
				ts := unix.NsecToTimespec(int64(wait))
				_ = unix.Nanosleep(&ts, nil)
			}
			if ctx.Err() != nil {
				return
			}
			_, _ = out.Write(q.data)
			b.health.lag(time.Since(q.at))
		}
	})
}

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
	return exec.Command("ip", append([]string{"netns", "exec", ns, name}, args...)...)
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
// run above it measured the bridge, not the path, and is void.
const MaxLagP99 = 500 * time.Microsecond

// lagStep is the histogram's resolution; the last bucket holds everything from lagBuckets-1 steps up.
const (
	lagStep    = 25 * time.Microsecond
	lagBuckets = 400 // 10 ms
)

// health is the bridge's own error: overflow drops and a histogram of delivery lag.
type health struct {
	overflow atomic.Uint64
	buckets  [lagBuckets]atomic.Uint64 // bucket i: lag in [i, i+1) steps
}

func (h *health) lag(d time.Duration) {
	h.buckets[min(int(max(d, 0)/lagStep), lagBuckets-1)].Add(1)
}

// Health is a snapshot of the bridge's own error since the bridge started.
type Health struct {
	Overflow uint64
	Buckets  [lagBuckets]uint64
}

// Health returns the bridge's counters now.
func (b *Bridge) Health() Health {
	var h Health
	h.Overflow = b.health.overflow.Load()
	for i := range h.Buckets {
		h.Buckets[i] = b.health.buckets[i].Load()
	}
	return h
}

// Since is the counters accumulated after before.
func (h Health) Since(before Health) Health {
	d := Health{Overflow: h.Overflow - before.Overflow}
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
	if p99 := h.LagQuantile(0.99); p99 > MaxLagP99 {
		return fmt.Sprintf("bridge delivery lag p99 ≤ %v exceeds %v", p99, MaxLagP99)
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
