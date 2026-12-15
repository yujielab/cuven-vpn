package romeclient

import (
	"io"
	"strconv"
	"syscall"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// t-lowat (R18 working latency, off by default): carrier T's socket keeps at most this many unsent bytes in the
// kernel (TCP_NOTSENT_LOWAT; Linux and Darwin). Without it the kernel's send buffer, autotuned to megabytes under a
// bulk upload, holds every byte the session writes: a 1-byte flow request or acknowledgement waits behind all of it
// (in-process emulation, 20 Mbit/s 80 ms: rpm-up 72 on carrier T against 735 idle). With it, writes wait in the
// process, where HTTP/2 interleaves the flows' frames. "t-lowat" alone is 16 KiB, as the relay's TCP connections
// have; t-lowat=N sets N bytes (4 KiB to 1 MiB).
const expTLowat = "t-lowat"

const (
	defaultTLowat = 16 << 10
	minTLowat     = 4 << 10
	maxTLowat     = 1 << 20
)

// tLowat returns the TCP_NOTSENT_LOWAT carrier T sets, or 0 without the switch.
func tLowat() int {
	v, ok := exp.Value(expTLowat)
	if !ok {
		return 0
	}
	if v == "" {
		return defaultTLowat
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return defaultTLowat
	}
	return min(max(n, minTLowat), maxTLowat)
}

// tControl is carrier T's net.Dialer Control: the socket options set before connect.
func tControl(lowat int) func(network, address string, c syscall.RawConn) error {
	if lowat == 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		setNotSentLowat(c, lowat)
		return nil
	}
}

// t-frame (R18 working latency, off by default): carrier T sends a flow's data in HTTP/2 DATA frames of at most this
// many bytes. x/net/http2 writes each frame whole under the connection's write lock and sizes it by what one read of
// the request body returns (up to 512 KiB, as the relay allows frames of 1 MiB): a flow's frame, a 1-byte request
// among them, waits for the frame ahead of it to reach the socket. "t-frame" alone is 8 KiB; t-frame=N sets N bytes
// (1 KiB to 64 KiB). Meant with t-lowat, which bounds what waits in the kernel.
const expTFrame = "t-frame"

const (
	defaultTFrame = 8 << 10
	minTFrame     = 1 << 10
	maxTFrame     = 64 << 10
)

// tFrame returns the largest DATA frame carrier T writes for a flow, or 0 without the switch.
func tFrame() int {
	v, ok := exp.Value(expTFrame)
	if !ok {
		return 0
	}
	if v == "" {
		return defaultTFrame
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return defaultTFrame
	}
	return min(max(n, minTFrame), maxTFrame)
}

// smallReads returns at most n bytes a read, and keeps Close (x/net/http2 closes the request body).
type smallReads struct {
	io.ReadCloser
	n int
}

func (r smallReads) Read(b []byte) (int, error) {
	if len(b) > r.n {
		b = b[:r.n]
	}
	return r.ReadCloser.Read(b)
}
