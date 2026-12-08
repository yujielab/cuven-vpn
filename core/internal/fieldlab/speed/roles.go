//go:build fieldlab && advlab && linux

package speed

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The origin speaks a one-line protocol over TCP, the same for every protocol under test:
//
//	"GET n\n"   the origin sends n bytes and closes;
//	"DOWN\n"    the origin sends until the client closes;
//	"UP\n"      the origin reads and discards until the client closes;
//	"PING\n"    the origin answers each line with one byte, until the client closes (RPM probes).
//
// Hosts are ports: host i of a page is OriginBase+i, so each host is its own connection as in a browser.
const (
	OriginBase  = 18000
	OriginHosts = 64
	OriginBulk  = 18100
)

// exitConnectFailed is a client role's exit status when the protocol itself failed to connect across the path (its
// handshake timed out or was refused): the orchestrator classifies it as the row's failure, not the harness's.
const exitConnectFailed = 3

// connectFailed marks a role error as the protocol failing to connect.
type connectFailed struct{ error }

func (c connectFailed) Unwrap() error { return c.error }

// roleEnv names the role the test binary runs when re-executed inside a namespace.
const roleEnv = "FIELDLAB_SPEED_ROLE"

// RunRole runs the role in FIELDLAB_SPEED_ROLE, if any, and exits; it returns when there is none.
func RunRole() {
	role := os.Getenv(roleEnv)
	if role == "" {
		return
	}
	var err error
	switch role {
	case "origin":
		err = serveOrigin(os.Getenv("FIELDLAB_SPEED_SENDER"))
	case "driver":
		err = drive(os.Getenv("FIELDLAB_SPEED_JOB"))
	case "wg":
		err = serveWG(os.Getenv("FIELDLAB_SPEED_SPEC"))
	case "solomon":
		err = serveSolomon(os.Getenv("FIELDLAB_SPEED_SPEC"))
	case "site":
		err = serveSite(os.Getenv("FIELDLAB_SPEED_SPEC"))
	default:
		err = fmt.Errorf("unknown role %q", role)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fieldlab speed:", err)
		var c connectFailed
		if errors.As(err, &c) {
			os.Exit(exitConnectFailed)
		}
		os.Exit(1)
	}
	os.Exit(0)
}

// serveOrigin listens on every host port and the bulk port, on all addresses of its namespace, until killed.
func serveOrigin(sender string) error {
	originSender = sender
	var listeners []net.Listener
	for _, port := range append(hostPorts(), OriginBulk) {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return err
		}
		listeners = append(listeners, l)
	}
	if err := serveOriginUDP(); err != nil { // udp.go: the real-time echo and the HTTP/3 server
		return err
	}
	fmt.Println("ready")
	var wg sync.WaitGroup
	for _, l := range listeners {
		wg.Go(func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				if err := setSender(c, originSender); err != nil {
					fmt.Fprintln(os.Stderr, "fieldlab speed: sender:", err)
					c.Close()
					continue
				}
				go originConn(c)
			}
		})
	}
	wg.Wait()
	return nil
}

func hostPorts() []int {
	ports := make([]int, OriginHosts)
	for i := range ports {
		ports[i] = OriginBase + i
	}
	return ports
}

var filler = make([]byte, 64<<10)

// originSender is the TCP congestion control the origin sends with (empty: the namespace default).
var originSender string

// setSender sets c's TCP congestion control to sender (reno, cubic or bbr); empty leaves the default.
func setSender(c net.Conn, sender string) error {
	if sender == "" {
		return nil
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, sender)
	}); err != nil {
		return err
	}
	return serr
}

func originConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	switch cmd, arg, _ := strings.Cut(strings.TrimSpace(line), " "); cmd {
	case "GET":
		n, err := strconv.Atoi(arg)
		if err != nil || n < 0 || n > 1<<30 {
			return
		}
		for n > 0 {
			k := min(n, len(filler))
			if _, err := c.Write(filler[:k]); err != nil {
				return
			}
			n -= k
		}
	case "DOWN":
		go func() { _, _ = io.Copy(io.Discard, r) }()
		for {
			if _, err := c.Write(filler); err != nil {
				return
			}
		}
	case "UP":
		// The receiver's count is the goodput: every 100 ms the origin sends back the bytes it has read so far.
		var got atomic.Int64
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 64<<10)
			for {
				n, err := r.Read(buf)
				got.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				if _, err := c.Write(binary.BigEndian.AppendUint64(nil, uint64(got.Load()))); err != nil {
					return
				}
			}
		}
	case "WHO":
		// The requester's address as the origin sees it: proves which way a row's traffic arrived.
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		_, _ = io.WriteString(c, host+"\n")
	case "PING":
		for {
			if _, err := r.ReadByte(); err != nil {
				return
			}
			if _, err := c.Write([]byte{'.'}); err != nil {
				return
			}
		}
	}
}

// Job is what the driver runs, inside the client namespace.
type Job struct {
	// Proxy is the SOCKS5 proxy's address in the client namespace, or empty to connect directly.
	Proxy string
	// Target is the origin's address as the proxy's server reaches it.
	Target netip.Addr
	// Kind is "page", "connect", "rpm", "down" or "up".
	Kind string
	// Seed picks the page's object sizes (the same page for every protocol).
	Seed uint64
	// Hosts is the page's host count; Measure the bulk window after Warm.
	Hosts         int
	Warm, Measure time.Duration
	// Deadline bounds one measurement.
	Deadline time.Duration
	// Sender is the TCP congestion control of the driver's own sockets (the upload sender when they carry the
	// path's TCP); empty leaves the namespace default.
	Sender string
}

// Result is one measurement. Seconds is the page time, the connect time or the bulk window; Mbit the goodput;
// RTTs the RPM probes' round trips.
type Result struct {
	// End is when the measurement ended, in Unix nanoseconds (the same clock as the orchestrator's).
	End     int64     `json:"end"`
	Seconds float64   `json:"seconds"`
	Bytes   int64     `json:"bytes"`
	Mbit    float64   `json:"mbit,omitempty"`
	RTTs    []float64 `json:"rtts_ms,omitempty"`
	// Loss is the real-time flow's share of packets with no echo (job "udp-rt", udp.go).
	Loss float64 `json:"loss,omitempty"`
	// Who is the requester's address as the origin saw it (job "who").
	Who string `json:"who,omitempty"`
	// Series is the receiver's byte count sampled every 10 ms (jobs "resume-down", "resume-up"): Unix nanoseconds
	// and bytes, for the harness to place against the outage it imposes meanwhile.
	Series [][2]int64 `json:"series,omitempty"`
	Err    string     `json:"err,omitempty"`
}

func drive(spec string) error {
	var job Job
	if err := json.Unmarshal([]byte(spec), &job); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), job.Deadline)
	defer cancel()
	var r Result
	var err error
	switch job.Kind {
	case "page":
		r, err = pageLoad(ctx, job)
	case "connect":
		r, err = connectOnce(ctx, job)
	case "down", "up":
		r, err = bulk(ctx, job, job.Kind == "up", false)
	case "resume-down", "resume-up":
		r, err = bulkSeries(ctx, job, job.Kind == "resume-up")
	case "rpm", "rpm-up":
		r, err = bulk(ctx, job, job.Kind == "rpm-up", true)
	case "who":
		r, err = who(ctx, job)
	case "udp-rt":
		r, err = realtime(ctx, job)
	case "h3-down":
		r, err = h3Download(ctx, job)
	default:
		err = fmt.Errorf("unknown job %q", job.Kind)
	}
	if err != nil {
		r.Err = err.Error()
	}
	if r.End == 0 {
		r.End = time.Now().UnixNano()
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

// PageSizes are the page's object sizes: Hosts objects, log-uniform in 1–200 KB, from seed. Host 0 is the
// document and is fetched first; the rest start together once it has arrived.
func PageSizes(seed uint64, hosts int) []int {
	rng := rand.New(rand.NewPCG(seed, 0x70616765))
	sizes := make([]int, hosts)
	for i := range sizes {
		sizes[i] = int(math.Exp(math.Log(1000) + rng.Float64()*(math.Log(200_000)-math.Log(1000))))
	}
	return sizes
}

func pageLoad(ctx context.Context, job Job) (Result, error) {
	sizes := PageSizes(job.Seed, job.Hosts)
	start := time.Now()
	if err := fetch(ctx, job, 0, sizes[0]); err != nil {
		return Result{}, fmt.Errorf("document: %w", err)
	}
	errs := make(chan error, len(sizes))
	for i := 1; i < len(sizes); i++ {
		go func() { errs <- fetch(ctx, job, i, sizes[i]) }()
	}
	var first error
	for range len(sizes) - 1 {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	if first != nil {
		return Result{}, first
	}
	var total int64
	for _, s := range sizes {
		total += int64(s)
	}
	return Result{Seconds: time.Since(start).Seconds(), Bytes: total}, nil
}

func fetch(ctx context.Context, job Job, host, size int) error {
	c, err := dial(ctx, job, OriginBase+host)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := fmt.Fprintf(c, "GET %d\n", size); err != nil {
		return err
	}
	n, err := io.Copy(io.Discard, c)
	if err == nil && n != int64(size) {
		err = fmt.Errorf("host %d: %d of %d bytes", host, n, size)
	}
	return err
}

// who asks the origin which address the request came from.
func who(ctx context.Context, job Job) (Result, error) {
	c, err := dial(ctx, job, OriginBase)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	if _, err := io.WriteString(c, "WHO\n"); err != nil {
		return Result{}, err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return Result{}, err
	}
	return Result{Who: strings.TrimSpace(line)}, nil
}

// connectOnce is the time from asking for a connection to the first byte of the origin's answer.
func connectOnce(ctx context.Context, job Job) (Result, error) {
	start := time.Now()
	c, err := dial(ctx, job, OriginBase)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := io.WriteString(c, "GET 1\n"); err != nil {
		return Result{}, err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return Result{}, err
	}
	end := time.Now()
	return Result{End: end.UnixNano(), Seconds: end.Sub(start).Seconds(), Bytes: 1}, nil
}

// bulk runs one bulk transfer for Warm+Measure and returns the goodput over Measure: bytes read in the window for
// a download, the origin's received count for an upload (bytes in the socket buffer are not goodput). With probes it
// also runs RPM probes during Measure, and fails if the bulk flow ended before the probes did.
func bulk(ctx context.Context, job Job, up, probes bool) (Result, error) {
	c, err := dial(ctx, job, OriginBulk)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	// count is the receiver's byte count: reads here for a download, the origin's reports for an upload.
	var count atomic.Int64
	done := make(chan error, 2)
	if up {
		if _, err := io.WriteString(c, "UP\n"); err != nil {
			return Result{}, err
		}
		go func() {
			for {
				if _, err := c.Write(filler); err != nil {
					done <- err
					return
				}
			}
		}()
		go func() {
			var b [8]byte
			for {
				if _, err := io.ReadFull(c, b[:]); err != nil {
					done <- err
					return
				}
				count.Store(int64(binary.BigEndian.Uint64(b[:])))
			}
		}()
	} else {
		if _, err := io.WriteString(c, "DOWN\n"); err != nil {
			return Result{}, err
		}
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, err := c.Read(buf)
				count.Add(int64(n))
				if err != nil {
					done <- err
					return
				}
			}
		}()
	}
	select {
	case <-time.After(job.Warm):
	case err := <-done:
		return Result{}, fmt.Errorf("bulk ended in warm-up: %w", err)
	}
	begin, from := time.Now(), count.Load()
	var rtts []float64
	if probes {
		if rtts, err = probe(ctx, job, job.Measure); err != nil {
			return Result{}, err
		}
		select {
		case err := <-done:
			return Result{}, fmt.Errorf("bulk ended during the probes: %w", err)
		default:
		}
	} else {
		select {
		case <-time.After(job.Measure):
		case err := <-done:
			return Result{}, fmt.Errorf("bulk ended: %w", err)
		}
	}
	end, to := time.Now(), count.Load()
	window := end.Sub(begin).Seconds()
	return Result{End: end.UnixNano(), Seconds: window, Bytes: to - from, Mbit: float64(to-from) * 8 / window / 1e6, RTTs: rtts}, nil
}

// bulkSeries is the resume cells' job: one bulk transfer for Warm + Measure, the receiver's byte count sampled every
// 10 ms. The transfer stalling (the harness blacks the path out meanwhile) is expected; only its ending is an error.
func bulkSeries(ctx context.Context, job Job, up bool) (Result, error) {
	c, err := dial(ctx, job, OriginBulk)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var count atomic.Int64
	done := make(chan error, 2)
	if up {
		if _, err := io.WriteString(c, "UP\n"); err != nil {
			return Result{}, err
		}
		go func() {
			for {
				if _, err := c.Write(filler); err != nil {
					done <- err
					return
				}
			}
		}()
		go func() {
			var b [8]byte
			for {
				if _, err := io.ReadFull(c, b[:]); err != nil {
					done <- err
					return
				}
				count.Store(int64(binary.BigEndian.Uint64(b[:])))
			}
		}()
	} else {
		if _, err := io.WriteString(c, "DOWN\n"); err != nil {
			return Result{}, err
		}
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, err := c.Read(buf)
				count.Add(int64(n))
				if err != nil {
					done <- err
					return
				}
			}
		}()
	}
	var series [][2]int64
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	end := time.Now().Add(job.Warm + job.Measure)
	for time.Now().Before(end) {
		select {
		case now := <-tick.C:
			series = append(series, [2]int64{now.UnixNano(), count.Load()})
		case err := <-done:
			// The series so far is still the answer to "did it resume": the harness reads a transfer that ended
			// before resuming as never resumed.
			return Result{End: time.Now().UnixNano(), Series: series}, fmt.Errorf("bulk ended: %w", err)
		}
	}
	return Result{End: time.Now().UnixNano(), Seconds: (job.Warm + job.Measure).Seconds(), Series: series}, nil
}

// probe measures application round trips on an idle connection beside the bulk flow for d: the RPM probe.
func probe(ctx context.Context, job Job, d time.Duration) ([]float64, error) {
	c, err := dial(ctx, job, OriginBase)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := io.WriteString(c, "PING\n"); err != nil {
		return nil, err
	}
	var rtts []float64
	end := time.Now().Add(d)
	var b [1]byte
	for time.Now().Before(end) {
		start := time.Now()
		if _, err := c.Write([]byte{'p'}); err != nil {
			return rtts, err
		}
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return rtts, err
		}
		rtts = append(rtts, float64(time.Since(start))/float64(time.Millisecond))
		time.Sleep(100 * time.Millisecond)
	}
	return rtts, nil
}

// dial connects to the origin's port, through the SOCKS5 proxy when there is one.
func dial(ctx context.Context, job Job, port int) (net.Conn, error) {
	target := netip.AddrPortFrom(job.Target, uint16(port))
	var d net.Dialer
	if job.Proxy == "" {
		c, err := d.DialContext(ctx, "tcp", target.String())
		if err == nil {
			if err = setSender(c, job.Sender); err != nil {
				c.Close()
				return nil, err
			}
		}
		return c, err
	}
	c, err := d.DialContext(ctx, "tcp", job.Proxy)
	if err != nil {
		return nil, err
	}
	if err := socks5(c, target); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// socks5 asks the proxy on c for a CONNECT to target (RFC 1928, no authentication) and waits for its answer.
func socks5(c net.Conn, target netip.AddrPort) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return err
	}
	if hello != [2]byte{5, 0} {
		return fmt.Errorf("socks5: method %v", hello)
	}
	req := []byte{5, 1, 0}
	if target.Addr().Is4() {
		a := target.Addr().As4()
		req = append(append(req, 1), a[:]...)
	} else {
		a := target.Addr().As16()
		req = append(append(req, 4), a[:]...)
	}
	req = binary.BigEndian.AppendUint16(req, target.Port())
	if _, err := c.Write(req); err != nil {
		return err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("socks5: reply %d", head[1])
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return err
		}
		skip = int(l[0]) + 2
	default:
		return errors.New("socks5: bad address type")
	}
	_, err := io.ReadFull(c, make([]byte, skip))
	return err
}
