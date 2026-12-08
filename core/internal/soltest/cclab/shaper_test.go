package cclab

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// A drop-tail bottleneck in user space, one per direction, shared by every flow of the lab: a packet waits for the
// bytes queued ahead of it to drain at rate, is dropped when the queue would pass limit, and arrives delay after it
// left the bottleneck. Sizes count 28 bytes of IPv4 and UDP header, as a line does.
type bottleneck struct {
	rate  float64 // bytes per second; 0: unlimited, no queue
	delay time.Duration
	limit int
	// Solomon CC lab additions: loss drops each packet at random before the queue; aggr delivers packets only at
	// multiples of it after the delay (aggregation, as Wi-Fi and batched receive paths have).
	loss float64
	aggr time.Duration
	rng  *rand.Rand

	mu      sync.Mutex
	departs []depart // packets in the queue, by the time each leaves it
	queued  int
	last    time.Time // when the last queued packet leaves
	dropped int
	lost    int
	maxQ    int
}

type depart struct {
	at   time.Time
	size int
}

const ipUDPHeader = 28

func newBottleneck(bps int64, delay time.Duration, limit int) *bottleneck {
	return &bottleneck{rate: float64(bps) / 8, delay: delay, limit: limit}
}

// admit returns when a packet of n bytes sent at now arrives, or false when the queue drops it.
func (b *bottleneck) admit(now time.Time, n int) (time.Time, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.loss > 0 {
		if b.rng == nil {
			b.rng = rand.New(rand.NewPCG(1, 2))
		}
		if b.rng.Float64() < b.loss {
			b.lost++
			return time.Time{}, false
		}
	}
	if b.rate == 0 {
		return b.aggregate(now.Add(b.delay)), true
	}
	n += ipUDPHeader
	i := 0
	for i < len(b.departs) && !b.departs[i].at.After(now) {
		b.queued -= b.departs[i].size
		i++
	}
	b.departs = b.departs[i:]
	if b.queued+n > b.limit {
		b.dropped++
		return time.Time{}, false
	}
	start := now
	if b.last.After(start) {
		start = b.last
	}
	done := start.Add(time.Duration(float64(n) / b.rate * float64(time.Second)))
	b.last = done
	b.departs = append(b.departs, depart{done, n})
	b.queued += n
	b.maxQ = max(b.maxQ, b.queued)
	return b.aggregate(done.Add(b.delay)), true
}

// aggregate rounds a delivery time up to the next multiple of aggr.
func (b *bottleneck) aggregate(at time.Time) time.Time {
	if b.aggr <= 0 {
		return at
	}
	if r := at.UnixNano() % int64(b.aggr); r != 0 {
		return at.Add(b.aggr - time.Duration(r))
	}
	return at
}

// queueMs is the queue's delay now: the time until its last packet leaves.
func (b *bottleneck) queueMs(now time.Time) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := b.last.Sub(now); d > 0 {
		return float64(d) / float64(time.Millisecond)
	}
	return 0
}

// sample records both queues every millisecond until the returned function is called, which gives their medians.
func (p *path) sample() func() (up, down float64) {
	stop := make(chan struct{})
	done := make(chan [2]float64)
	go func() {
		var u, d []float64
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case now := <-tick.C:
				u, d = append(u, p.up.queueMs(now)), append(d, p.down.queueMs(now))
			case <-stop:
				done <- [2]float64{medianOf(u), medianOf(d)}
				return
			}
		}
	}()
	return func() (float64, float64) { close(stop); r := <-done; return r[0], r[1] }
}

func medianOf(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	return s[len(s)/2]
}

// line releases packets at their arrival times, in order (a FIFO with one delay never reorders).
type line struct{ q chan timed }

type timed struct {
	at   time.Time
	b    []byte
	send func([]byte)
}

func newLine() *line {
	l := &line{q: make(chan timed, 1<<16)}
	go func() {
		for p := range l.q {
			if d := time.Until(p.at); d > 0 {
				time.Sleep(d)
			}
			p.send(p.b)
		}
	}()
	return l
}

// path is the lab's two bottlenecks with their release lines. forward makes a front address for a UDP server:
// clients send to the front, the path carries their packets to the server and the answers back.
type path struct {
	up, down         *bottleneck
	upLine, downLine *line
	closers          []func()
	mu               sync.Mutex
}

func newPath(up, down *bottleneck) *path {
	return &path{up: up, down: down, upLine: newLine(), downLine: newLine()}
}

func (p *path) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.closers {
		c()
	}
}

func (p *path) forward(t testing.TB, server *net.UDPAddr) *net.UDPAddr {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	_ = front.SetReadBuffer(8 << 20)
	_ = front.SetWriteBuffer(8 << 20)
	var mu sync.Mutex
	backs := map[netip.AddrPort]*net.UDPConn{}
	p.mu.Lock()
	p.closers = append(p.closers, func() {
		_ = front.Close()
		mu.Lock()
		for _, b := range backs {
			_ = b.Close()
		}
		mu.Unlock()
	})
	p.mu.Unlock()
	back := func(client netip.AddrPort) *net.UDPConn {
		mu.Lock()
		defer mu.Unlock()
		if b := backs[client]; b != nil {
			return b
		}
		b, err := net.DialUDP("udp4", nil, server)
		if err != nil {
			return nil
		}
		_ = b.SetReadBuffer(8 << 20)
		_ = b.SetWriteBuffer(8 << 20)
		backs[client] = b
		go func() {
			buf := make([]byte, 65536)
			for {
				n, err := b.Read(buf)
				if err != nil {
					return
				}
				if at, ok := p.down.admit(time.Now(), n); ok {
					p.downLine.q <- timed{at, append([]byte(nil), buf[:n]...),
						func(x []byte) { _, _ = front.WriteToUDPAddrPort(x, client) }}
				}
			}
		}()
		return b
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			b := back(from)
			if b == nil {
				return
			}
			if at, ok := p.up.admit(time.Now(), n); ok {
				p.upLine.q <- timed{at, append([]byte(nil), buf[:n]...), func(x []byte) { _, _ = b.Write(x) }}
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr)
}

// The bottleneck's arithmetic: serialization at the rate, the queue's limit, and the delay after it.
func TestBottleneck(t *testing.T) {
	b := newBottleneck(8_000_000, 40*time.Millisecond, 3000) // 1 MB/s: 1 ms per 1000 bytes
	t0 := time.Unix(0, 0)
	at, ok := b.admit(t0, 1000-ipUDPHeader)
	if !ok || at != t0.Add(41*time.Millisecond) {
		t.Fatalf("first: %v %v", at.Sub(t0), ok)
	}
	at, _ = b.admit(t0, 1000-ipUDPHeader) // behind the first
	if at != t0.Add(42*time.Millisecond) {
		t.Fatalf("second: %v", at.Sub(t0))
	}
	b.admit(t0, 1000-ipUDPHeader)
	if _, ok := b.admit(t0, 1000-ipUDPHeader); ok {
		t.Fatal("the fourth kB passed a 3 kB queue")
	}
	at, ok = b.admit(t0.Add(1500*time.Microsecond), 1000-ipUDPHeader) // the first has left
	if !ok || at != t0.Add(44*time.Millisecond) {
		t.Fatalf("after a departure: %v %v", at.Sub(t0), ok)
	}
	if at, _ := b.admit(t0.Add(time.Second), 1000-ipUDPHeader); at != t0.Add(time.Second+41*time.Millisecond) {
		t.Fatalf("idle line: %v", at.Sub(t0))
	}
}
