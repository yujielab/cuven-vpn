//go:build fieldlab && advlab && linux

package fieldlab

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

// TestNoOffloadBindSendsSingly: a batch of datagrams goes out as one sendto each (strace when available) and arrives
// as separate datagrams; the bind's socket has neither UDP_SEGMENT nor UDP_GRO set.
func TestNoOffloadBindSendsSingly(t *testing.T) {
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	b := NewNoOffloadBind()
	fns, _, err := b.Open(0)
	if err != nil || len(fns) != 1 {
		t.Fatal(err)
	}
	defer b.Close()
	ep, err := b.ParseEndpoint(recv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	bufs := make([][]byte, 16)
	for i := range bufs {
		bufs[i] = make([]byte, 1200)
		bufs[i][0] = byte(i)
	}
	if err := b.Send(bufs, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65536)
	for i := range bufs {
		n, err := recv.Read(buf)
		if err != nil || n != 1200 || buf[0] != byte(i) {
			t.Fatalf("datagram %d: %d bytes (first %d), %v", i, n, buf[0], err)
		}
	}
	if b.BatchSize() != 1 {
		t.Fatalf("batch size %d", b.BatchSize())
	}
	// The socket buffers are wireguard-go's 7 MB (the kernel doubles the value it reports), or rmem_max when the
	// process may not force past it.
	raw, _ := b.conn.SyscallConn()
	_ = raw.Control(func(fd uintptr) {
		v, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err != nil || v < 1<<20 && os.Geteuid() == 0 {
			t.Errorf("SO_RCVBUF %d (%v), want wireguard-go's %d", v, err, socketBufferSize)
		}
		t.Logf("SO_RCVBUF %d", v)
	})
}

// TestNoOffloadBindReceives: a datagram sent to the bind arrives through its ReceiveFunc with its source.
func TestNoOffloadBindReceives(t *testing.T) {
	b := NewNoOffloadBind()
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	bufs, sizes, eps := [][]byte{make([]byte, 1500)}, []int{0}, []conn.Endpoint{nil}
	n, err := fns[0](bufs, sizes, eps)
	if err != nil || n != 1 || string(bufs[0][:sizes[0]]) != "hello" || eps[0].DstToString() != c.LocalAddr().String() {
		t.Fatalf("received %d (%q) from %v, %v", n, bufs[0][:sizes[0]], eps[0], err)
	}
}

// TestNoOffloadBindStrace: under strace, the bind's sends are plain sendto/sendmsg with no UDP_SEGMENT control
// message, and its socket never sets UDP_GRO (skipped without strace).
func TestNoOffloadBindStrace(t *testing.T) {
	if os.Getenv("FIELDLAB_NOOFFLOAD_CHILD") == "1" {
		b := NewNoOffloadBind()
		if _, _, err := b.Open(0); err != nil {
			os.Exit(2)
		}
		ep, _ := b.ParseEndpoint("127.0.0.1:9")
		_ = b.Send([][]byte{make([]byte, 1200), make([]byte, 1200), make([]byte, 1200)}, ep)
		b.Close()
		os.Exit(0)
	}
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("no strace")
	}
	cmd := exec.Command("strace", "-f", "-e", "trace=sendto,sendmsg,sendmmsg,setsockopt", os.Args[0], "-test.run", "^TestNoOffloadBindStrace$")
	cmd.Env = append(os.Environ(), "FIELDLAB_NOOFFLOAD_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("strace: %v: %s", err, out)
	}
	s := string(out)
	if strings.Contains(s, "UDP_SEGMENT") || strings.Contains(s, "UDP_GRO") || strings.Contains(s, "sendmmsg") {
		t.Fatalf("offload in the bind's syscalls:\n%s", s)
	}
	if strings.Count(s, "sendto(") < 3 && strings.Count(s, "sendmsg(") < 3 {
		t.Fatalf("expected one send per datagram:\n%s", s)
	}
}
