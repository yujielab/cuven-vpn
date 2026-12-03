//go:build fieldlab && advlab

package fieldlab

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// The bulk service behind every row's server: a client connects, sends one
// byte (0 download, 1 upload), and the server streams incompressible bytes to
// it (download) or reads and discards what it sends (upload) until the
// connection closes. The same service runs in every row, behind the tunnel's
// inner stack (WireGuard-based rows) or on loopback behind a proxy protocol's
// server (Hysteria 2 and the other proxy rows).

const (
	bulkDownload byte = 0
	bulkUpload   byte = 1
)

// ServeBulk serves the bulk service on l until it is closed.
func ServeBulk(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serveBulk(c)
	}
}

func serveBulk(c net.Conn) {
	defer c.Close()
	var op [1]byte
	if _, err := io.ReadFull(c, op[:]); err != nil {
		return
	}
	if op[0] == bulkUpload {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	buf := incompressible(64 << 10)
	for {
		if _, err := c.Write(buf); err != nil {
			return
		}
	}
}

// incompressible returns n pseudo-random bytes (xorshift), so no layer can
// compress the stream.
func incompressible(n int) []byte {
	b := make([]byte, n)
	x := uint64(0x9e3779b97f4a7c15)
	for i := 0; i+8 <= n; i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		binary.LittleEndian.PutUint64(b[i:], x)
	}
	return b
}

// Interval is the width of Transfer.Intervals.
const Interval = 100 * time.Millisecond

// Transfer is one measured bulk transfer.
type Transfer struct {
	Bytes   int64   `json:"bytes"`
	Seconds float64 `json:"seconds"`
	// Mbps is goodput in megabits per second over the measured span.
	Mbps float64 `json:"mbps"`
	// Intervals are the bytes moved in each Interval of the span.
	Intervals []int64 `json:"intervals"`
}

// LongestStall is the longest run of empty intervals.
func (t Transfer) LongestStall() time.Duration {
	var run, longest int
	for _, n := range t.Intervals {
		if n == 0 {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return time.Duration(longest) * Interval
}

// MaxStall is the longest stall a valid run may have.
const MaxStall = time.Second

// MinShareClean is the least goodput, as a share of the path rate, a valid
// run may have on a clean path.
const MinShareClean = 0.10

// Validity says why t is not a valid run ("" when it is), by the outlier
// policy fixed before data comes in (R3): no bytes for more than MaxStall
// inside the span, or on a clean path goodput below MinShareClean of the path
// rate (pathMbps).
func Validity(t Transfer, pathMbps float64, clean bool) string {
	if st := t.LongestStall(); st > MaxStall {
		return fmt.Sprintf("stall: no bytes for %v inside the span", st)
	}
	if clean && pathMbps > 0 && t.Mbps < MinShareClean*pathMbps {
		return fmt.Sprintf("goodput %.2f Mbit/s < %.0f %% of the path rate on a clean path", t.Mbps, 100*MinShareClean)
	}
	return ""
}

// Download measures the bulk stream on c: after warmup, the clock starts at
// the first read and counts the bytes read, by when they were read, for
// span. The warm-up absorbs the handshake and slow start.
func Download(c net.Conn, warmup, span time.Duration) (Transfer, error) {
	if _, err := c.Write([]byte{bulkDownload}); err != nil {
		return Transfer{}, err
	}
	buf := make([]byte, 64<<10)
	measureFrom := time.Now().Add(warmup)
	// The deadline bounds the wait for the first byte after the warm-up.
	_ = c.SetReadDeadline(measureFrom.Add(span))
	var began, end time.Time
	t := Transfer{Intervals: make([]int64, (span+Interval-1)/Interval)}
	for {
		n, err := c.Read(buf)
		now := time.Now()
		switch {
		case began.IsZero() && now.After(measureFrom):
			// The first read after the warm-up starts the clock; its bytes
			// arrived before it.
			began, end = now, now.Add(span)
			_ = c.SetReadDeadline(end)
		case !began.IsZero() && !now.After(end):
			t.Bytes += int64(n)
			t.Intervals[min(int(now.Sub(began)/Interval), len(t.Intervals)-1)] += int64(n)
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return Transfer{}, err
		}
		if !began.IsZero() && now.After(end) {
			break
		}
	}
	if began.IsZero() {
		return Transfer{}, errors.New("fieldlab: no data after the warm-up")
	}
	t.Seconds = span.Seconds()
	t.Mbps = float64(t.Bytes) * 8 / t.Seconds / 1e6
	return t, nil
}

// Upload sends incompressible bytes on c for warmup plus span and returns
// the goodput over span, by the bytes the inner TCP accepted for sending: the
// bottleneck holds back the writer once the send buffer is full, which the
// warm-up ensures, so at both ends of the span the buffer holds about the
// same and the count tracks delivery. The server discards the bytes.
func Upload(c net.Conn, warmup, span time.Duration) (Transfer, error) {
	if _, err := c.Write([]byte{bulkUpload}); err != nil {
		return Transfer{}, err
	}
	buf := incompressible(16 << 10)
	began := time.Now().Add(warmup)
	end := began.Add(span)
	_ = c.SetWriteDeadline(end)
	t := Transfer{Intervals: make([]int64, (span+Interval-1)/Interval)}
	for {
		n, err := c.Write(buf)
		now := time.Now()
		if now.After(began) && !now.After(end) {
			t.Bytes += int64(n)
			t.Intervals[min(int(now.Sub(began)/Interval), len(t.Intervals)-1)] += int64(n)
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return Transfer{}, err
		}
		if now.After(end) {
			break
		}
	}
	t.Seconds = span.Seconds()
	t.Mbps = float64(t.Bytes) * 8 / t.Seconds / 1e6
	return t, nil
}
