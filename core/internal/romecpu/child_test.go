package romecpu

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// A split measurement runs the relay, the origin and the device in a child process (this test binary's
// TestServeChild). The device's packets reach the client process over a SOCK_SEQPACKET socket pair, one packet per
// message, as a TUN device's file descriptor gives them: the client process then holds what the lab's client process
// holds (its packet I/O, engine, netstack, protocol and UDP socket), and its own rusage is the measurement.

// packetConn is a Pipe over one end of the socket pair.
type packetConn struct{ c *net.UnixConn }

func (p packetConn) WritePacket(b []byte) error { _, err := p.c.Write(b); return err }

func (p packetConn) ReadPacket(context.Context) ([]byte, error) {
	b := make([]byte, 2048)
	n, err := p.c.Read(b)
	return b[:n], err
}

func fileConn(f *os.File) (*net.UnixConn, error) {
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}

// TestServeChild is the child of a split measurement (CUVEN_ROMECPU_SERVE=1, the socket pair's end as fd 3). It
// prints the link and the origin's address, then runs the transfers its standard input asks for ("OP SIZE RATE
// [VIA]"), from the device (or, with VIA, from a kernel TCP connection to VIA: the client's forwarder), answering "DONE ok" or "DONE <error>", until standard input closes.
func TestServeChild(t *testing.T) {
	if os.Getenv("CUVEN_ROMECPU_SERVE") == "" {
		t.Skip("the child of a split measurement")
	}
	r := startRelay(t)
	origin := startOrigin(t, hostAddr(t))
	c, err := fileConn(os.NewFile(3, "tun"))
	if err != nil {
		t.Fatal(err)
	}
	dial := deviceDialer(device(t, packetConn{c}))
	if ms, _ := strconv.Atoi(os.Getenv("CUVEN_ROMECPU_RTT_MS")); ms > 0 {
		// Carrier Q only, through a path with this RTT.
		relayAddr := netip.AddrPortFrom(r.link.Hosts[0], r.link.Port)
		r.link.Port = delayUDP(t, relayAddr, time.Duration(ms)*time.Millisecond/2).Port()
		r.link.Carriers = rome.CarrierQUIC
	}
	text, err := r.link.Encode()
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("ROMECPU %s %s\n", text, origin)
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		size, _ := strconv.ParseInt(f[1], 10, 64)
		rate, _ := strconv.ParseInt(f[2], 10, 64)
		up0, down0, upB0, downB0 := upPackets.Load(), downPackets.Load(), upBytes.Load(), downBytes.Load()
		via := dial
		if len(f) > 3 {
			via = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", f[3])
			}
		}
		if err := runErr(via, origin, f[0][0], size, rate); err != nil {
			fmt.Printf("DONE %v\n", err)
		} else {
			fmt.Printf("DONE ok %d %d\n", upPackets.Load()-up0, downPackets.Load()-down0)
			fmt.Fprintf(os.Stderr, "romecpu child: datagrams up %d (%d B, largest %d), down %d (%d B, largest %d)\n",
				upPackets.Load()-up0, upBytes.Load()-upB0, upMax.Load(), downPackets.Load()-down0, downBytes.Load()-downB0,
				downMax.Load())
		}
	}
	os.Exit(0) // the parent ended; the device's reads do not stop on their own
}

// child is a started child.
type child struct {
	link   *relay
	origin netip.AddrPort
	tun    *net.UnixConn // the client's end of the socket pair
	cmd    *bufio.Writer
	out    *bufio.Scanner
	stdin  io.Closer
	via    string // the client's forwarder, for a socks shape
	up     int64  // datagrams of the last transfer, client to relay (with a delayed path)
	down   int64
}

// startChild starts the child process with GOMAXPROCS procs (0: the default).
func startChild(t testing.TB, procs int) *child {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds { // room for bursts, as a TUN's queue has
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4<<20)
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	}
	theirs := os.NewFile(uintptr(fds[1]), "tun-child")
	cmd := exec.Command(os.Args[0], "-test.run=^TestServeChild$")
	if cpus := os.Getenv("CUVEN_ROMECPU_CHILD_CPUS"); cpus != "" {
		cmd = exec.Command("taskset", "-c", cpus, os.Args[0], "-test.run=^TestServeChild$")
	}
	cmd.Env = append(os.Environ(), "CUVEN_ROMECPU_SERVE=1", "CUVEN_ROMECPU=")
	if procs > 0 {
		cmd.Env = append(cmd.Env, fmt.Sprintf("GOMAXPROCS=%d", procs))
	}
	cmd.ExtraFiles = []*os.File{theirs}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	theirs.Close()
	ours, err := fileConn(os.NewFile(uintptr(fds[0]), "tun"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = cmd.Wait()
		ours.Close()
	})
	ch := &child{tun: ours, cmd: bufio.NewWriter(stdin), out: bufio.NewScanner(stdout), stdin: stdin}
	for ch.out.Scan() {
		f := strings.Fields(ch.out.Text())
		if len(f) != 3 || f[0] != "ROMECPU" {
			continue
		}
		l, err := rome.ParseLink(f[1])
		if err != nil {
			t.Fatal(err)
		}
		ch.link, ch.origin = &relay{link: l}, netip.MustParseAddrPort(f[2])
		return ch
	}
	t.Fatal("the child did not start")
	return nil
}

// transfer asks the child's device for one transfer and waits for it. With a delayed path, ch.up and ch.down are
// then the datagrams the client sent and received.
func (ch *child) transfer(op byte, size, rate int64) error {
	fmt.Fprintf(ch.cmd, "%c %d %d %s\n", op, size, rate, ch.via)
	if err := ch.cmd.Flush(); err != nil {
		return err
	}
	for ch.out.Scan() {
		if s, ok := strings.CutPrefix(ch.out.Text(), "DONE "); ok {
			f := strings.Fields(s)
			if len(f) != 3 || f[0] != "ok" {
				return fmt.Errorf("child: %s", s)
			}
			ch.up, _ = strconv.ParseInt(f[1], 10, 64)
			ch.down, _ = strconv.ParseInt(f[2], 10, 64)
			return nil
		}
	}
	return io.ErrUnexpectedEOF
}

// Pipe returns the client's end as a Pipe.
func (ch *child) Pipe() tunneltest.Pipe { return packetConn{ch.tun} }
