//go:build fieldlab && advlab

package fieldlab

import (
	"encoding/binary"
	"errors"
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

// Transfer is one measured bulk transfer.
type Transfer struct {
	Bytes   int64   `json:"bytes"`
	Seconds float64 `json:"seconds"`
	// Mbps is goodput in megabits per second over the measured span.
	Mbps float64 `json:"mbps"`
}

// Download reads the bulk stream on c for warmup plus span and returns the
// goodput over span alone (the warm-up absorbs slow start and the handshake).
func Download(c net.Conn, warmup, span time.Duration) (Transfer, error) {
	if _, err := c.Write([]byte{bulkDownload}); err != nil {
		return Transfer{}, err
	}
	buf := make([]byte, 64<<10)
	start := time.Now()
	measureFrom := start.Add(warmup)
	end := measureFrom.Add(span)
	_ = c.SetReadDeadline(end)
	var counted int64
	var began time.Time
	for {
		n, err := c.Read(buf)
		now := time.Now()
		if now.After(measureFrom) {
			if began.IsZero() {
				began = measureFrom
			}
			counted += int64(n)
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || now.After(end) {
				break
			}
			return Transfer{}, err
		}
		if now.After(end) {
			break
		}
	}
	if began.IsZero() {
		return Transfer{}, errors.New("fieldlab: no data after the warm-up")
	}
	secs := span.Seconds()
	return Transfer{Bytes: counted, Seconds: secs, Mbps: float64(counted) * 8 / secs / 1e6}, nil
}
