package speedtest

import (
	"context"
	"io"
	"math"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// sizedBody is the body of a fake relay's answer: prefix, then filler up to
// size bytes in all, at most piece bytes a read (0: as many as asked). After
// size bytes it ends, or, with hold, keeps the stream open until the
// request's context ends.
type sizedBody struct {
	ctx      context.Context
	prefix   []byte
	size     int64
	piece    int
	hold     bool
	consumed int64 // Bytes handed out.
}

func (b *sizedBody) Read(p []byte) (int, error) {
	// A cancelled request's stream fails, as on a real connection.
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if b.consumed >= b.size {
		if !b.hold {
			return 0, io.EOF
		}
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
	if b.piece > 0 && len(p) > b.piece {
		p = p[:b.piece]
	}
	p = p[:min(int64(len(p)), b.size-b.consumed)]
	for i := range p {
		if offset := b.consumed + int64(i); offset < int64(len(b.prefix)) {
			p[i] = b.prefix[offset]
		} else {
			p[i] = 0x5a
		}
	}
	b.consumed += int64(len(p))
	return len(p), nil
}

func (b *sizedBody) Close() error { return nil }

// sizedRelay answers every speed test request with a 200, the speed
// feature, and a body of its shape; an upload's body is read first, as the
// relay does.
type sizedRelay struct {
	answer string // The prefix of the body.
	size   int64
	piece  int
	hold   bool
	body   *sizedBody // The last answer's.
}

func (f *sizedRelay) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return nil, err
		}
	}
	f.body = &sizedBody{ctx: r.Context(), prefix: []byte(f.answer), size: f.size, piece: f.piece, hold: f.hold}
	header := http.Header{cuventransport.RelayHeader: {cuventransport.RelayFeatures{Speed: true}.Header()}}
	return &http.Response{StatusCode: http.StatusOK, Header: header, Body: f.body, ContentLength: -1, Request: r}, nil
}

// countTotals returns a count that adds to *total and reports a part that
// is not positive, and the running total passing n.
func countTotals(t *testing.T, name string, n int64, total *int64) func(int64) {
	return func(part int64) {
		if part <= 0 {
			t.Errorf("%s: count(%d)", name, part)
		}
		if *total <= n && *total+part > n {
			t.Errorf("%s: counted past the %d bytes requested", name, n)
		}
		*total += part
	}
}

// A relay that sends more than the requested bytes fails the download at
// its first extra byte, at once even while it keeps the stream open: the
// live count never passes the requested size, and nothing is read past it.
// One that sends exactly the size passes, whatever the size of its reads.
func TestRelayDownloadStopsAtSize(t *testing.T) {
	timeout := StandardPlan().RequestTimeout
	const n = 1_000_000
	for _, c := range []struct {
		name  string
		size  int64
		piece int
		hold  bool
		ok    bool
	}{
		{name: "exact", size: n, ok: true},
		{name: "exact in small reads", size: n, piece: 1000, ok: true},
		{name: "exact in odd reads", size: n, piece: readChunk - 7, ok: true},
		{name: "short", size: n - 1},
		{name: "one more", size: n + 1},
		{name: "a chunk more", size: n + readChunk},
		{name: "many chunks more", size: n + 50*readChunk},
		{name: "more in small reads", size: n + 10_000, piece: 1000},
		{name: "more, then held open", size: n + 3*readChunk/2, hold: true},
		{name: "endless", size: math.MaxInt64},
	} {
		relay := &sizedRelay{size: c.size, piece: c.piece, hold: c.hold}
		conn := &relayConn{rt: relay, authority: "relay.test:443", prefix: "/p"}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		var total int64
		start := time.Now()
		err := conn.Download(ctx, n, countTotals(t, c.name, n, &total))
		elapsed := time.Since(start)
		cancel()
		if c.ok {
			if err != nil || total != n || relay.body.consumed != n {
				t.Errorf("%s: %v, counted %d, read %d", c.name, err, total, relay.body.consumed)
			}
			continue
		}
		if code, _ := codeOf(err); err == nil || code != ErrProtocol {
			t.Errorf("%s: %v", c.name, err)
		}
		if elapsed > timeout/10 {
			t.Errorf("%s: failed after %v", c.name, elapsed)
		}
		// One byte past the size is enough to tell, well inside the bound
		// of one read chunk.
		if extra := relay.body.consumed - n; extra > 1 {
			t.Errorf("%s: read %d bytes past the size", c.name, extra)
		}
		if c.size > n && total != n {
			t.Errorf("%s: counted %d of the %d bytes received in time", c.name, total, n)
		}
	}
}

// The upload answer is read only up to its bound, and the count of an
// upload is what was sent: a relay that follows the right answer with an
// endless stream fails it at once.
func TestRelayUploadAnswerBounded(t *testing.T) {
	timeout := StandardPlan().RequestTimeout
	const n = 1_000_000
	answer := strconv.Itoa(n)
	for _, c := range []struct {
		name string
		size int64
		ok   bool
	}{
		{name: "exact", size: int64(len(answer)), ok: true},
		{name: "endless", size: math.MaxInt64},
	} {
		relay := &sizedRelay{answer: answer, size: c.size}
		conn := &relayConn{rt: relay, authority: "relay.test:443", prefix: "/p"}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		var total int64
		start := time.Now()
		err := conn.Upload(ctx, n, countTotals(t, c.name, n, &total))
		elapsed := time.Since(start)
		cancel()
		if total != n {
			t.Errorf("%s: counted %d of %d bytes", c.name, total, n)
		}
		if c.ok {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if code, _ := codeOf(err); err == nil || code != ErrProtocol || elapsed > timeout/10 {
			t.Errorf("%s: %v after %v", c.name, err, elapsed)
		}
		// The answer's bound, then what drain reads so the stream ends
		// cleanly.
		if relay.body.consumed > maxUploadAnswer+4096 {
			t.Errorf("%s: read %d bytes of the answer", c.name, relay.body.consumed)
		}
	}
}
