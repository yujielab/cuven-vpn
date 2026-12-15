package romeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTLowatSwitch(t *testing.T) {
	for _, tc := range []struct {
		set  string
		want int
	}{
		{"", 16 << 10}, {"builtin=off", 0}, {"t-lowat=off", 0}, {"t-lowat", 16 << 10}, {"t-lowat=4096", 4096}, {"t-lowat=1", 4 << 10}, {"t-lowat=99999999", 1 << 20},
		{"t-lowat=x", 16 << 10},
	} {
		withExp(t, tc.set)
		if got := tLowat(); got != tc.want {
			t.Errorf("%q: %d, want %d", tc.set, got, tc.want)
		}
	}
	for _, tc := range []struct {
		set  string
		want int
	}{
		{"", 0}, {"t-frame", 8 << 10}, {"t-frame=4096", 4096}, {"t-frame=10", 1 << 10}, {"t-frame=1000000", 64 << 10},
	} {
		withExp(t, tc.set)
		if got := tFrame(); got != tc.want {
			t.Errorf("%q: %d, want %d", tc.set, got, tc.want)
		}
	}
}

// The dialer's Control sets TCP_NOTSENT_LOWAT on carrier T's socket (Linux here; Darwin has the same option).
func TestTLowatSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads the option back with Linux getsockopt")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, lowat := range []int{0, 4096} {
		d := &net.Dialer{Control: tControl(lowat)}
		c, err := d.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := c.(*net.TCPConn).SyscallConn()
		var got int
		_ = raw.Control(func(fd uintptr) { got, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT) })
		_ = c.Close()
		if lowat != 0 && got != lowat {
			t.Errorf("lowat %d: the socket has %d", lowat, got)
		}
		if lowat == 0 && got == 4096 {
			t.Error("no switch: the socket has a lowat")
		}
	}
}

// smallReads hands the body to x/net/http2 in reads of at most n bytes: frames of at most n.
func TestSmallReads(t *testing.T) {
	r := smallReads{io.NopCloser(strings.NewReader(strings.Repeat("x", 10000))), 4096}
	var sizes []int
	buf := make([]byte, 512<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			sizes = append(sizes, n)
		}
		if err != nil {
			break
		}
	}
	if len(sizes) != 3 || sizes[0] != 4096 || sizes[1] != 4096 || sizes[2] != 1808 {
		t.Fatalf("reads %v", sizes)
	}
}

// With t-lowat and t-frame, a carrier T stream still carries its bytes whole and in order (small frames, both
// TLS stacks).
func TestCarrierTLowatFrameEcho(t *testing.T) {
	withExp(t, "t-lowat=4096,t-frame=1024")
	s := startH2Server(t, []string{"h2", "http/1.1"}, []tls.CurveID{tls.X25519MLKEM768})
	for _, persona := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		c, err := dialCarrier(ctx, s.config(persona), CarrierT, s.addr, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		str, err := c.Open(ctx, connectRequest())
		if err != nil {
			t.Fatal(err)
		}
		str.RaiseReceiveWindow(4 << 20)
		want := make([]byte, 300<<10)
		_, _ = rand.Read(want)
		go func() { _, _ = str.Write(want); _ = str.CloseWrite() }()
		if rsp, err := str.Response(ctx); err != nil || rsp.StatusCode != http.StatusOK {
			t.Fatalf("response %v, %v", rsp, err)
		}
		got, err := io.ReadAll(str)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("persona %v: echoed %d of %d bytes, equal %v, %v", persona, len(got), len(want), bytes.Equal(got, want), err)
		}
		_ = c.Close()
		cancel()
	}
}
