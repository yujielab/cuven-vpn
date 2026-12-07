//go:build fieldlab && advlab

package fieldlab

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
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
func ServeBulk(l net.Listener) { ServeBulkTo(l, "") }

// UploadResultFile is where ServeBulkTo writes each upload's Transfer, in its
// result directory: the out-of-band copy the runner reads when the tunnel did
// not deliver the in-band one.
const UploadResultFile = "upload-result.json"

// ServeBulkTo is ServeBulk that also writes every upload's Transfer to
// resultDir/UploadResultFile ("" writes none).
func ServeBulkTo(l net.Listener, resultDir string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serveBulk(c, resultDir)
	}
}

// ReadUploadResult reads the out-of-band upload Transfer from dir; ok is
// false when there is none.
func ReadUploadResult(dir string) (t Transfer, ok bool) {
	b, err := os.ReadFile(filepath.Join(dir, UploadResultFile))
	if err != nil || json.Unmarshal(b, &t) != nil {
		return Transfer{}, false
	}
	return t, true
}

func writeUploadResult(dir string, t Transfer) {
	b, err := json.Marshal(t)
	if err != nil {
		return
	}
	tmp := filepath.Join(dir, UploadResultFile+".part")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(dir, UploadResultFile))
	}
}

func serveBulk(c net.Conn, resultDir string) {
	defer c.Close()
	var op [1]byte
	if _, err := io.ReadFull(c, op[:]); err != nil {
		return
	}
	if op[0] == bulkUpload {
		serveUpload(c, resultDir)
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
	// LongestGap is the longest time inside the span between reads that
	// returned data (counting the span's start and end as reads).
	LongestGap time.Duration `json:"longestGapNs"`
	// Source says where an upload's result came from: "in-band" (through the
	// tunnel) or "out-of-band" (the server's file, when the tunnel did not
	// deliver it); empty for a download.
	Source string `json:"source,omitempty"`
	// Failure is the tunnel failure that ended the run, as the client saw it
	// (the tunnel did not come up, carry a connection or any data): a flag,
	// with the transfer at zero.
	Failure string `json:"failure,omitempty"`
}

// MaxStall is the gap at which a run is flagged as stalled (inclusive).
const MaxStall = time.Second

// MinShareClean is the goodput, as a share of the path rate, below which a
// run on a clean path is flagged.
const MinShareClean = 0.10

// Flag names the protocol behaviour in t that the outlier policy marks (""
// when none), fixed before data comes in (R3): a gap of MaxStall or more
// inside the span, or on a clean path goodput below MinShareClean of the path
// rate (pathMbps). A flagged run is a result: it is kept at its measured
// value, and each comparison is reported with and without flagged runs.
func Flag(t Transfer, pathMbps float64, clean bool) string {
	if t.Failure != "" {
		return t.Failure
	}
	if t.LongestGap >= MaxStall {
		return fmt.Sprintf("stall: no data for %v inside the span", t.LongestGap.Round(time.Millisecond))
	}
	if clean && pathMbps > 0 && t.Mbps < MinShareClean*pathMbps {
		return fmt.Sprintf("goodput %.2f Mbit/s < %.0f %% of the path rate on a clean path", t.Mbps, 100*MinShareClean)
	}
	return ""
}

// meter counts the bytes of a span by when they moved.
type meter struct {
	t          Transfer
	began, end time.Time
	last       time.Time
	span       time.Duration
}

func newMeter(span time.Duration) *meter {
	return &meter{span: span, t: Transfer{Intervals: make([]int64, (span+Interval-1)/Interval)}}
}

func (m *meter) start(now time.Time) { m.began, m.end, m.last = now, now.Add(m.span), now }

func (m *meter) add(n int, now time.Time) {
	if n <= 0 || now.After(m.end) {
		return
	}
	m.t.Bytes += int64(n)
	m.t.Intervals[min(int(now.Sub(m.began)/Interval), len(m.t.Intervals)-1)] += int64(n)
	m.t.LongestGap = max(m.t.LongestGap, now.Sub(m.last))
	m.last = now
}

// Settle is the start of the span left out of goodput: what a tunnel buffered
// during the warm-up drains into the first second and would flatter the row
// (lead, 2026-12-07: every row is measured over seconds 2-10). Stalls and the
// per-interval counts still cover the whole span.
const Settle = time.Second

func (m *meter) finish() Transfer {
	m.t.LongestGap = max(m.t.LongestGap, m.end.Sub(m.last))
	skip := 0
	if m.span > 2*Settle {
		skip = int(Settle / Interval)
	}
	m.t.Bytes = 0
	for _, n := range m.t.Intervals[skip:] {
		m.t.Bytes += n
	}
	m.t.Seconds = (m.span - time.Duration(skip)*Interval).Seconds()
	m.t.Mbps = float64(m.t.Bytes) * 8 / m.t.Seconds / 1e6
	return m.t
}

// ErrNoUploadResult is returned when the server's in-band upload result does
// not arrive; the runner then reads the out-of-band copy.
var ErrNoUploadResult = errors.New("fieldlab: no upload result")

// ErrNoData is returned when no data arrives after the warm-up: the tunnel
// carried no stream, which the runner flags (value 0), never reruns.
var ErrNoData = errors.New("fieldlab: no data after the warm-up")

// measureReads reads r until the span ends: after warmup the clock starts at
// the first read and counts the bytes read, by when they were read, for span.
func measureReads(c net.Conn, warmup, span time.Duration) (Transfer, error) {
	buf := make([]byte, 64<<10)
	measureFrom := time.Now().Add(warmup)
	// The deadline bounds the wait for the first byte after the warm-up.
	_ = c.SetReadDeadline(measureFrom.Add(span))
	m := newMeter(span)
	started := false
	for {
		n, err := c.Read(buf)
		now := time.Now()
		switch {
		case !started && now.After(measureFrom):
			// The first read after the warm-up starts the clock; its bytes
			// arrived before it.
			started = true
			m.start(now)
			_ = c.SetReadDeadline(m.end)
		case started:
			m.add(n, now)
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return Transfer{}, err
		}
		if started && now.After(m.end) {
			break
		}
	}
	if !started {
		return Transfer{}, ErrNoData
	}
	return m.finish(), nil
}

// Download measures the bulk stream from the server on c.
func Download(c net.Conn, warmup, span time.Duration) (Transfer, error) {
	if _, err := c.Write([]byte{bulkDownload}); err != nil {
		return Transfer{}, err
	}
	return measureReads(c, warmup, span)
}

// Upload sends incompressible bytes on c until the server, which measures
// what it receives exactly as Download does, returns its Transfer.
func Upload(c net.Conn, warmup, span time.Duration) (Transfer, error) {
	var hdr [17]byte
	hdr[0] = bulkUpload
	binary.BigEndian.PutUint64(hdr[1:], uint64(warmup))
	binary.BigEndian.PutUint64(hdr[9:], uint64(span))
	if _, err := c.Write(hdr[:]); err != nil {
		return Transfer{}, err
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := incompressible(16 << 10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(warmup + 2*span + 30*time.Second))
	var t Transfer
	if err := json.NewDecoder(c).Decode(&t); err != nil {
		return Transfer{}, fmt.Errorf("%w: %v", ErrNoUploadResult, err)
	}
	if t.Bytes == 0 && t.Seconds == 0 {
		return Transfer{}, ErrNoData
	}
	return t, nil
}

// serveUpload measures an upload and returns the Transfer on c, then
// discards the rest until the client closes.
func serveUpload(c net.Conn, resultDir string) {
	var hdr [16]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	warmup := time.Duration(binary.BigEndian.Uint64(hdr[:8]))
	span := time.Duration(binary.BigEndian.Uint64(hdr[8:]))
	if warmup < 0 || span <= 0 || warmup > time.Hour || span > time.Hour {
		return
	}
	t, err := measureReads(c, warmup, span)
	if err != nil {
		t = Transfer{} // the client reports no data
	} else if resultDir != "" {
		writeUploadResult(resultDir, t) // before the in-band copy, which a stalled tunnel may never carry
	}
	_ = c.SetReadDeadline(time.Time{})
	if err := json.NewEncoder(c).Encode(t); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, c)
}
