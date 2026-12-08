//go:build linux && recoverylab

package recoverylab

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

const (
	labDelay = 40 * time.Millisecond // each way: 80 ms RTT
	labRate  = 20_000_000            // bit/s, each way
	labMTU   = 1500
)

// lab is the path: the root namespace's TUN (the client's side) and the namespace's (the relay's).
type lab struct {
	ns       string
	client   netip.Addr
	server   netip.Addr
	up, down *pipe
	black    atomic.Bool
	wire     wireCount // client → relay packets dropped during a blackout
}

// wireCount is what the client sent into a blackout.
type wireCount struct {
	packets, bytes, quicLong, quicInitial, syn atomic.Uint64
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func newLab(t *testing.T) *lab {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip is not installed")
	}
	id := os.Getpid() % 250
	l := &lab{ns: fmt.Sprintf("cvrl%d", os.Getpid()),
		client: netip.AddrFrom4([4]byte{10, 78, byte(id), 1}), server: netip.AddrFrom4([4]byte{10, 78, byte(id), 2})}
	dev := fmt.Sprintf("cvr%d", os.Getpid()%1000000)
	_ = exec.Command("ip", "netns", "del", l.ns).Run()
	run(t, "ip", "netns", "add", l.ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", l.ns).Run() })
	run(t, "ip", "-n", l.ns, "link", "set", "lo", "up")
	run(t, "ip", "-n", l.ns, "tuntap", "add", "dev", "tun0", "mode", "tun")
	run(t, "ip", "-n", l.ns, "link", "set", "tun0", "mtu", strconv.Itoa(labMTU))
	run(t, "ip", "-n", l.ns, "addr", "add", l.server.String(), "peer", l.client.String(), "dev", "tun0")
	run(t, "ip", "-n", l.ns, "link", "set", "tun0", "up")
	run(t, "ip", "tuntap", "add", "dev", dev, "mode", "tun")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", dev).Run() })
	run(t, "ip", "link", "set", dev, "mtu", strconv.Itoa(labMTU))
	run(t, "ip", "addr", "add", l.client.String(), "peer", l.server.String(), "dev", dev)
	run(t, "ip", "link", "set", dev, "up")
	cli, srv := openTUN(t, "", dev), openTUN(t, l.ns, "tun0")
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	l.up, l.down = newPipe(srv, stop), newPipe(cli, stop)
	go l.read(cli, l.up, true)
	go l.read(srv, l.down, false)
	return l
}

// inNS runs f on a thread inside the namespace ns ("" is the caller's). The thread is never unlocked, so it exits
// with the goroutine and its namespace never leaks.
func inNS(ns string, f func() error) error {
	if ns == "" {
		return f()
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		target, err := unix.Open("/var/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			done <- err
			return
		}
		defer unix.Close(target)
		if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
			done <- err
			return
		}
		done <- f()
	}()
	return <-done
}

func openTUN(t *testing.T, ns, dev string) *os.File {
	t.Helper()
	var file *os.File
	err := inNS(ns, func() error {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		request, err := unix.NewIfreq(dev)
		if err != nil {
			return err
		}
		request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
			unix.Close(fd)
			return err
		}
		file = os.NewFile(uintptr(fd), dev)
		return nil
	})
	if err != nil {
		t.Fatalf("tun %s: %v", dev, err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

// listen opens the relay's sockets inside the namespace (rometest.Options.Listen).
func (l *lab) listen(t testing.TB) (*net.UDPConn, net.Listener) {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	err := inNS(l.ns, func() error {
		for range 20 {
			var err error
			if udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: l.server.AsSlice()}); err != nil {
				return err
			}
			if tcp, err = net.Listen("tcp4", udp.LocalAddr().String()); err == nil {
				return nil
			}
			udp.Close()
		}
		return fmt.Errorf("no port free on both UDP and TCP")
	})
	if err != nil {
		t.Fatal(err)
	}
	return udp, tcp
}

func (l *lab) read(tun *os.File, to *pipe, up bool) {
	buf := make([]byte, 65536)
	for {
		n, err := tun.Read(buf)
		if err != nil {
			return
		}
		b := buf[:n]
		if l.black.Load() {
			if up {
				l.wire.count(b)
			}
			continue
		}
		to.send(b)
	}
}

func (w *wireCount) count(b []byte) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return
	}
	w.packets.Add(1)
	w.bytes.Add(uint64(len(b)))
	ihl := int(b[0]&0xf) * 4
	switch b[9] {
	case unix.IPPROTO_UDP:
		if len(b) > ihl+8 && b[ihl+8]&0x80 != 0 {
			w.quicLong.Add(1)
			if b[ihl+8]&0x30 == 0 {
				w.quicInitial.Add(1)
			}
		}
	case unix.IPPROTO_TCP:
		if len(b) > ihl+13 && b[ihl+13]&0x12 == 0x02 {
			w.syn.Add(1)
		}
	}
}

func (w *wireCount) reset() {
	for _, c := range []*atomic.Uint64{&w.packets, &w.bytes, &w.quicLong, &w.quicInitial, &w.syn} {
		c.Store(0)
	}
}

func (w *wireCount) String() string {
	return fmt.Sprintf("%d packets (%d B), %d QUIC long-header (%d Initial), %d TCP SYN", w.packets.Load(), w.bytes.Load(),
		w.quicLong.Load(), w.quicInitial.Load(), w.syn.Load())
}

// pipe is one direction: the rate with a 100 ms drop-tail queue, then the delay.
type pipe struct {
	out       *os.File
	mu        sync.Mutex
	departure time.Time
	queue     chan packet
}

type packet struct {
	at   time.Time
	data []byte
}

func newPipe(out *os.File, stop <-chan struct{}) *pipe {
	p := &pipe{out: out, queue: make(chan packet, 1<<16)}
	go func() {
		for {
			var pk packet
			select {
			case <-stop:
				return
			case pk = <-p.queue:
			}
			if wait := time.Until(pk.at); wait > 0 {
				time.Sleep(wait)
			}
			_, _ = p.out.Write(pk.data)
		}
	}()
	return p
}

func (p *pipe) send(b []byte) {
	now := time.Now()
	p.mu.Lock()
	start := now
	if p.departure.After(now) {
		start = p.departure
	}
	if start.Sub(now) > 100*time.Millisecond {
		p.mu.Unlock()
		return
	}
	p.departure = start.Add(time.Duration(len(b)) * 8 * time.Second / labRate)
	at := p.departure
	p.mu.Unlock()
	select {
	case p.queue <- packet{at: at.Add(labDelay), data: slices.Clone(b)}:
	default:
	}
}

// origin answers "GET n\n" with n bytes and closes; it returns the address (loopback: the relay dials from the root
// namespace).
func origin(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "GET ")))
				buf := make([]byte, 32<<10)
				for n > 0 {
					m := min(n, len(buf))
					if _, err := c.Write(buf[:m]); err != nil {
						return
					}
					n -= m
				}
			}()
		}
	}()
	return ln.Addr().String()
}

var networks atomic.Uint64

// session starts a relay and a product session through the lab, configured as the app's engine does (0-RTT allowed,
// a ticket store), with the carriers CUVEN_RECOVERY_CARRIER names.
func (l *lab) session(t *testing.T) *romeclient.Session {
	t.Helper()
	relay := rometest.Start(t, rometest.Options{Resume: true, EarlyData: true, Listen: l.listen, Host: l.server})
	link := relay.NewUser(t, "")
	cfg := romeclient.Config{Link: link, AllowEarly: true, Tickets: romeclient.NewTicketStore(link),
		Network: fmt.Sprintf("recoverylab-%d", networks.Add(1))}
	switch os.Getenv("CUVEN_RECOVERY_CARRIER") {
	case "q":
		cfg.Order = []romeclient.CarrierKind{romeclient.CarrierQ}
	case "t":
		cfg.Order = []romeclient.CarrierKind{romeclient.CarrierT}
	}
	s := romeclient.New(cfg)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// connect is one inner connection as core/tunnel carries a device's: open, "GET 1", the first byte; then the
// device's FIN, and the flow is closed once the origin's end arrived. It returns when the first byte came.
func connect(s *romeclient.Session, target string, deadline time.Duration) (time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	c, err := s.OpenTCP(ctx, target)
	if err != nil {
		return time.Time{}, err
	}
	finish := func() { // the device closed: its FIN goes up, the flow ends with the origin's
		go func() {
			_ = c.(interface{ CloseWrite() error }).CloseWrite()
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}()
	}
	got := make(chan error, 1)
	go func() {
		if _, err := c.Write([]byte("GET 1\n")); err != nil {
			got <- err
			return
		}
		_, err := io.ReadFull(c, make([]byte, 1))
		got <- err
	}()
	select {
	case err := <-got:
		at := time.Now()
		if err != nil {
			_ = c.Close()
			return at, err
		}
		finish()
		return at, nil
	case <-ctx.Done():
		finish()
		return time.Time{}, ctx.Err()
	}
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func setExperiments(t *testing.T) string {
	set := os.Getenv("CUVEN_RECOVERY_EXP")
	exp.Set(set)
	t.Cleanup(func() { exp.Set("") })
	if set == "" {
		set = "(none)"
	}
	return set
}

func summary(xs []float64) string {
	if len(xs) == 0 {
		return "no runs"
	}
	s := slices.Clone(xs)
	sort.Float64s(s)
	sum := 0.0
	for _, x := range s {
		sum += x
	}
	return fmt.Sprintf("mean %.0f ms, median %.0f ms, min %.0f ms, max %.0f ms (n=%d)", sum/float64(len(s)), s[len(s)/2],
		s[0], s[len(s)-1], len(s))
}

// TestReconnect is the matrix's reconnect cell (in-process emulation).
func TestReconnect(t *testing.T) {
	set := setExperiments(t)
	outage := 10 * time.Second
	if d, err := time.ParseDuration(os.Getenv("CUVEN_RECOVERY_OUTAGE")); err == nil && d > 0 {
		outage = d
	}
	l := newLab(t)
	target := origin(t)
	var figures []float64
	for i := range envInt("CUVEN_RECOVERY_RUNS", 3) {
		s := l.session(t)
		if _, err := connect(s, target, 5*time.Second); err != nil {
			t.Fatalf("connect before the outage: %v", err)
		}
		if os.Getenv("CUVEN_RECOVERY_IDLE") == "1" {
			time.Sleep(time.Second) // the first flow's end crosses before the outage: an idle session
		}
		before := s.Stats()
		l.wire.reset()
		l.black.Store(true)
		time.Sleep(outage)
		during := s.Stats()
		wire := l.wire.String()
		l.black.Store(false)
		back := time.Now()
		won := make(chan time.Time, 1)
		var attempts, failed atomic.Int64
		tick := time.NewTicker(100 * time.Millisecond)
		timeout := time.After(60 * time.Second)
		var end time.Time
	loop:
		for {
			attempts.Add(1)
			go func() {
				at, err := connect(s, target, time.Second)
				if err != nil {
					failed.Add(1)
					return
				}
				select {
				case won <- at:
				default:
				}
			}()
			select {
			case end = <-won:
				break loop
			case <-timeout:
				t.Fatalf("no inner connection within 60 s of the path's return")
			case <-tick.C:
			}
		}
		tick.Stop()
		ms := float64(end.Sub(back)) / float64(time.Millisecond)
		figures = append(figures, ms)
		after := s.Stats()
		t.Logf("run %d: %.0f ms; attempts %d (failed so far %d); carrier %v; reconnections %d during the outage, %d in all; flows lost %d, resumed %d; sent into the outage: %s",
			i, ms, attempts.Load(), failed.Load(), after.Carrier, during.Reconnections-before.Reconnections,
			after.Reconnections-before.Reconnections, after.FlowsLost, after.FlowsResumed, wire)
		time.Sleep(3 * time.Second) // recover-return-q: the carrier once the session settled
		t.Logf("run %d: carrier 3 s later %v", i, s.Stats().Carrier)
		s.Close()
	}
	t.Logf("RECONNECT exp=%s carrier=%q outage=%v: %s", set, os.Getenv("CUVEN_RECOVERY_CARRIER"), outage, summary(figures))
}

// TestBlackout is continuity's blackout cell (in-process emulation): a download, a 3 s blackout 3 s into it, the
// longest stall of the inner data.
func TestBlackout(t *testing.T) {
	set := setExperiments(t)
	const blackout = 3 * time.Second
	l := newLab(t)
	target := origin(t)
	var stalls []float64
	for i := range envInt("CUVEN_RECOVERY_RUNS", 3) {
		s := l.session(t)
		c, err := s.OpenTCP(t.Context(), target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("GET 1000000000\n")); err != nil {
			t.Fatal(err)
		}
		var last atomic.Int64 // unix ns of the last read
		var worst atomic.Int64
		var total atomic.Int64
		readErr := make(chan error, 1)
		start := time.Now()
		last.Store(start.UnixNano())
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, err := c.Read(buf)
				now := time.Now().UnixNano()
				if n > 0 {
					if gap := now - last.Load(); gap > worst.Load() && time.Duration(now-start.UnixNano()) > 2*time.Second {
						worst.Store(gap)
					}
					last.Store(now)
					total.Add(int64(n))
				}
				if err != nil {
					readErr <- err
					return
				}
			}
		}()
		time.Sleep(3 * time.Second)
		l.wire.reset()
		l.black.Store(true)
		time.Sleep(blackout)
		wire := l.wire.String()
		l.black.Store(false)
		var failure error
		select {
		case failure = <-readErr:
		case <-time.After(6 * time.Second):
		}
		stall := time.Duration(worst.Load())
		if open := time.Since(time.Unix(0, last.Load())); open > stall {
			stall = open // still stalled when the measurement ended
		}
		st := s.Stats()
		ms := float64(stall) / float64(time.Millisecond)
		stalls = append(stalls, ms)
		t.Logf("run %d: longest stall %.0f ms (%.0f ms after the path's return); %d MB; flow error %v; carrier %v; reconnections %d; flows lost %d, resumed %d; sent into the blackout: %s",
			i, ms, ms-float64(blackout/time.Millisecond), total.Load()>>20, failure, st.Carrier, st.Reconnections, st.FlowsLost,
			st.FlowsResumed, wire)
		_ = c.Close()
		s.Close()
	}
	t.Logf("BLACKOUT exp=%s carrier=%q blackout=%v: stall %s", set, os.Getenv("CUVEN_RECOVERY_CARRIER"), blackout, summary(stalls))
}
