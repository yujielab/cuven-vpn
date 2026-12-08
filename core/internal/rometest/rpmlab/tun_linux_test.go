//go:build rpmlab && linux

package rpmlab

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// tunPath carries IP packets between this network namespace and a lab namespace through the path's bottlenecks:
// two TUN devices, one moved into the lab namespace, and the bottlenecks between them. Kernel TCP runs at both
// ends with its own congestion control and loss, so carrier T sees a real line. Needs root.
type tunPath struct {
	ns   string
	peer string // the lab namespace's address
}

// tunNets counts the lab's TUN paths: each gets its own /30 (10.77.n.0/30), so a path that is still up (until its
// test's cleanup) never shadows the next one's route.
var tunNets atomic.Int32

func newTunPath(t *testing.T, p *path, peerCC string) *tunPath {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip is not installed")
	}
	id := rand.IntN(1 << 20)
	n := tunNets.Add(1) % 250
	local, peer := fmt.Sprintf("10.77.%d.1", n), fmt.Sprintf("10.77.%d.2", n)
	ns, a, b := fmt.Sprintf("rpmlab%d", id), fmt.Sprintf("rpa%d", id), fmt.Sprintf("rpb%d", id)
	run := func(args ...string) {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	run("ip", "netns", "add", ns)
	fa, fb := openTun(t, a), openTun(t, b)
	t.Cleanup(func() {
		_ = fa.Close()
		_ = fb.Close()
		_ = exec.Command("ip", "netns", "del", ns).Run()
	})
	run("ip", "link", "set", b, "netns", ns)
	run("ip", "addr", "add", local+"/30", "dev", a)
	run("ip", "link", "set", a, "up")
	run("ip", "-n", ns, "addr", "add", peer+"/30", "dev", b)
	run("ip", "-n", ns, "link", "set", b, "up")
	run("ip", "-n", ns, "link", "set", "lo", "up")
	if peerCC != "" {
		run("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.tcp_congestion_control="+peerCC)
	}
	carry := func(from, to *os.File, b *bottleneck, l *line) {
		buf := make([]byte, 65536)
		for {
			n, err := from.Read(buf)
			if err != nil {
				return
			}
			if at, ok := b.admit(time.Now(), n-ipUDPHeader); ok { // n is the IP packet: its headers are counted
				l.q <- timed{at, append([]byte(nil), buf[:n]...), func(x []byte) { _, _ = to.Write(x) }}
			}
		}
	}
	go carry(fa, fb, p.up, p.upLine)
	go carry(fb, fa, p.down, p.downLine)
	return &tunPath{ns: ns, peer: peer}
}

func openTun(t *testing.T, name string) *os.File {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no TUN: %v", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("TUNSETIFF %s: %v", name, err)
	}
	return os.NewFile(uintptr(fd), name)
}

// listenIn opens a TCP listener inside the lab namespace; its connections stay there.
func (tp *tunPath) listenIn(t *testing.T) net.Listener {
	var ln net.Listener
	tp.in(t, func() {
		var err error
		if ln, err = net.Listen("tcp4", net.JoinHostPort(tp.peer, "0")); err != nil {
			t.Fatal(err)
		}
	})
	return ln
}

func (tp *tunPath) in(t *testing.T, fn func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	target, err := os.Open("/var/run/netns/" + tp.ns)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET); err != nil {
			panic(err) // the thread must not go back to the scheduler in the lab namespace
		}
	}()
	fn()
}
