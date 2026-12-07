package cuventransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

// TCP-TERM lab diagnostics (CUVEN_TRM_DIAG=1 in the relay's environment; off otherwise, and never set by the
// installer): once a second per spliced stream, the bytes each way and how long the splice waited reading its source
// and writing its destination, so a slow direction shows whether data is not arriving (flow control credit, the
// client) or not draining (the destination); and each failed dial's kind, address family and port. Stderr only; no
// address is printed.
var tcpTermDiag = os.Getenv("CUVEN_TRM_DIAG") == "1"

// diagDir measures one direction of a splice.
type diagDir struct {
	bytes, readWait, writeWait atomic.Int64 // bytes; nanoseconds blocked in Read and in Write
}

var diagStreams atomic.Int64

// diagSplice prints up's and down's measures once a second until done.
func diagSplice(up, down *diagDir, done <-chan struct{}) {
	id := diagStreams.Add(1)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastUp, lastDown [3]int64
	report := func(name string, d *diagDir, last *[3]int64) string {
		b, r, w := d.bytes.Load(), d.readWait.Load(), d.writeWait.Load()
		s := fmt.Sprintf("%s %.2f Mbit/s read-wait %dms write-wait %dms", name, float64(b-last[0])*8/1e6,
			(r-last[1])/1e6, (w-last[2])/1e6)
		*last = [3]int64{b, r, w}
		return s
	}
	for {
		select {
		case <-done:
			fmt.Fprintf(os.Stderr, "trm-diag stream %d: done, up %d B, down %d B\n", id, up.bytes.Load(), down.bytes.Load())
			return
		case <-tick.C:
			fmt.Fprintf(os.Stderr, "trm-diag stream %d: %s | %s\n", id, report("up", up, &lastUp),
				report("down", down, &lastDown))
		}
	}
}

// diagDialFailed prints a failed dial's kind, family and port.
func diagDialFailed(destination netip.AddrPort, err error) {
	kind := "other"
	var errno syscall.Errno
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		kind = "timeout"
	case errors.As(err, &errno):
		kind = errno.Error()
	}
	family := "IPv6"
	if destination.Addr().Unmap().Is4() {
		family = "IPv4"
	}
	fmt.Fprintf(os.Stderr, "trm-diag dial failed: %s, %s port %d\n", kind, family, destination.Port())
}
