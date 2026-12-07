//go:build fieldlab && advlab && linux

// Package continuity measures what survives a lost connection or blocked UDP (handoff package C): a hash-checked
// download whose path dies mid-way, UDP blocked from the start, UDP blocked mid-download, and where Rome's flow
// resumption stops. It has its own origin and driver roles (a download of a fixed size whose every byte is checked)
// and a bridge filter that kills the flows of the moment or all UDP.
//
// TestMeasure runs the cells CONT_CELLS names and writes one JSON line per run to CONT_OUT; TestReport reads such
// files (CONT_IN, a glob) and writes the Markdown and the merged JSON. See run.sh.
package continuity

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

const (
	roleEnv    = "ROMELAB_CONT_ROLE"
	originPort = 18200
)

func TestMain(m *testing.M) {
	switch os.Getenv(roleEnv) {
	case "origin":
		exit(serveOrigin())
	case "driver":
		exit(drive(os.Getenv("ROMELAB_CONT_JOB")))
	}
	speed.RunRole() // the stock origin and driver (WHO check, connect and bulk jobs of cell 2)
	os.Exit(m.Run())
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "continuity:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// ---- the origin and the driver ----

// stream is the download's content: a ChaCha8 stream from seed, so a missing, repeated or misplaced byte shows.
func stream(seed uint64) *rand.ChaCha8 {
	var s [32]byte
	binary.LittleEndian.PutUint64(s[:], seed)
	copy(s[8:], "romelab continuity")
	return rand.NewChaCha8(s)
}

// serveOrigin answers "GET n seed\n" with n bytes of stream(seed) and closes. It sends with CUBIC, as the stock
// origin does at the default settings.
func serveOrigin() error {
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", originPort))
	if err != nil {
		return err
	}
	fmt.Println("ready")
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if raw, err := c.(*net.TCPConn).SyscallConn(); err == nil {
				_ = raw.Control(func(fd uintptr) {
					_ = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "cubic")
				})
			}
			line, err := bufio.NewReader(c).ReadString('\n')
			if err != nil {
				return
			}
			var n int64
			var seed uint64
			if _, err := fmt.Sscanf(line, "GET %d %d", &n, &seed); err != nil || n < 0 {
				return
			}
			src := stream(seed)
			buf := make([]byte, 64<<10)
			for n > 0 {
				k := int(min(n, int64(len(buf))))
				_, _ = src.Read(buf[:k])
				if _, err := c.Write(buf[:k]); err != nil {
					return
				}
				n -= int64(k)
			}
		}()
	}
}

// Job is one download, run by the driver in the client namespace.
type Job struct {
	Proxy  string
	Target netip.Addr
	Size   int64
	Seed   uint64
	// ReadBps, when set, makes the driver read at this rate for the first SlowFor of the download (0: all of it).
	ReadBps  int64
	SlowFor  time.Duration
	Deadline time.Duration
}

// Download is the driver's result.
type Download struct {
	Start int64 `json:"start_unix_ns"`
	// OK: every byte arrived, each equal to the expected stream, and the origin's end followed.
	OK    bool  `json:"ok"`
	Bytes int64 `json:"bytes"`
	// Mismatch is the offset of the first wrong byte, or -1.
	Mismatch int64   `json:"mismatch"`
	TTFB     float64 `json:"ttfb_s"`
	Seconds  float64 `json:"seconds"`
	// MaxStall is the longest time without a byte arriving, between the request and the end (or the error);
	// StallAt when it began, in seconds after the start.
	MaxStall float64 `json:"max_stall_s"`
	StallAt  float64 `json:"stall_at_s"`
	// PerSecond are the bytes read in each second of the download.
	PerSecond []int64 `json:"per_second"`
	Err       string  `json:"err,omitempty"`
}

func drive(spec string) error {
	var job Job
	if err := json.Unmarshal([]byte(spec), &job); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(download(job))
}

func download(job Job) (d Download) {
	d.Mismatch = -1
	start := time.Now()
	d.Start = start.UnixNano()
	last := start
	note := func(now time.Time) {
		if gap := now.Sub(last).Seconds(); gap > d.MaxStall {
			d.MaxStall, d.StallAt = gap, last.Sub(start).Seconds()
		}
		last = now
	}
	defer func() {
		now := time.Now()
		note(now)
		d.Seconds = now.Sub(start).Seconds()
	}()
	fail := func(err error) Download {
		d.Err = err.Error()
		return d
	}
	ctx, cancel := context.WithTimeout(context.Background(), job.Deadline)
	defer cancel()
	var dialer net.Dialer
	target := netip.AddrPortFrom(job.Target, originPort)
	addr := target.String()
	if job.Proxy != "" {
		addr = job.Proxy
	}
	c, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail(err)
	}
	defer c.Close()
	_ = c.SetDeadline(start.Add(job.Deadline))
	if job.Proxy != "" {
		if err := socks5(c, target); err != nil {
			return fail(err)
		}
	}
	if _, err := fmt.Fprintf(c, "GET %d %d\n", job.Size, job.Seed); err != nil {
		return fail(err)
	}
	want := stream(job.Seed)
	size := 64 << 10
	if job.ReadBps > 0 {
		size = 8 << 10
	}
	buf, exp := make([]byte, size), make([]byte, size)
	var first time.Time
	for {
		n, err := c.Read(buf)
		now := time.Now()
		if n > 0 {
			note(now)
			if first.IsZero() {
				first = now
				d.TTFB = now.Sub(start).Seconds()
			}
			_, _ = want.Read(exp[:n])
			if d.Mismatch < 0 && !bytes.Equal(buf[:n], exp[:n]) {
				for i := range n {
					if buf[i] != exp[i] {
						d.Mismatch = d.Bytes + int64(i)
						break
					}
				}
			}
			d.Bytes += int64(n)
			sec := int(now.Sub(start) / time.Second)
			for len(d.PerSecond) <= sec {
				d.PerSecond = append(d.PerSecond, 0)
			}
			d.PerSecond[sec] += int64(n)
			if job.ReadBps > 0 && (job.SlowFor == 0 || now.Sub(first) < job.SlowFor) {
				due := first.Add(time.Duration(float64(d.Bytes) * 8 / float64(job.ReadBps) * float64(time.Second)))
				if job.SlowFor > 0 && due.After(first.Add(job.SlowFor)) {
					due = first.Add(job.SlowFor)
				}
				time.Sleep(time.Until(due))
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(err)
		}
	}
	switch {
	case d.Mismatch >= 0:
		d.Err = fmt.Sprintf("wrong byte at offset %d", d.Mismatch)
	case d.Bytes != job.Size:
		d.Err = fmt.Sprintf("ended after %d of %d bytes", d.Bytes, job.Size)
	default:
		d.OK = true
	}
	return d
}

// socks5 is a CONNECT to target without authentication (RFC 1928).
func socks5(c net.Conn, target netip.AddrPort) error {
	a := target.Addr().As4()
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, a[:]...)
	req = binary.BigEndian.AppendUint16(req, target.Port())
	if _, err := c.Write(req); err != nil {
		return err
	}
	var rsp [12]byte // method reply (2) and an IPv4 CONNECT reply (10)
	if _, err := io.ReadFull(c, rsp[:]); err != nil {
		return fmt.Errorf("socks5: %w", err)
	}
	if rsp[0] != 5 || rsp[1] != 0 || rsp[3] != 0 || rsp[5] != 1 {
		return fmt.Errorf("socks5: reply %v", rsp)
	}
	return nil
}

// ---- the filter ----

// gate is the bridge filter: it notes every UDP and TCP flow (protocol and ports; the addresses are the bridge's
// two) and, after a cut, drops the flows that existed until then (cutFlows) or every UDP packet (cutUDP), in both
// directions, without a reset.
type gate struct {
	mu      sync.Mutex
	seen    map[[5]byte]struct{}
	dead    map[[5]byte]struct{}
	mode    atomic.Int32 // 0 pass, 1 dead flows, 2 all UDP
	dropped atomic.Uint64
}

const (
	cutNone  = ""
	cutFlows = "flows"
	cutUDP   = "udp"
)

func (g *gate) filter(pkt []byte, up bool, _ time.Time) (drop, reset bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	proto := pkt[9]
	if proto != unix.IPPROTO_TCP && proto != unix.IPPROTO_UDP || len(pkt) < ihl+4 {
		return false, false
	}
	mode := g.mode.Load()
	if mode == 2 {
		if proto == unix.IPPROTO_UDP {
			g.dropped.Add(1)
			return true, false
		}
		return false, false
	}
	key := [5]byte{proto, pkt[ihl], pkt[ihl+1], pkt[ihl+2], pkt[ihl+3]}
	if !up { // client port first
		key[1], key[2], key[3], key[4] = key[3], key[4], key[1], key[2]
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if mode == 1 {
		if _, ok := g.dead[key]; ok {
			g.dropped.Add(1)
			return true, false
		}
		return false, false
	}
	g.seen[key] = struct{}{}
	return false, false
}

func (g *gate) cut(kind string) {
	switch kind {
	case cutFlows:
		g.mu.Lock()
		g.dead = g.seen
		g.mode.Store(1)
		g.mu.Unlock()
	case cutUDP:
		g.mode.Store(2)
	}
}

// ---- the cells ----

// Cell is one experiment: a path, a download and a cut.
type Cell struct {
	ID, Title string
	Path      string // a speed.BulkPaths name
	Size      int64
	// Cut is what the bridge starts dropping CutAfter into the download (cutNone: an undisturbed run); UDPFromStart
	// drops all UDP before anything starts.
	Cut          string
	CutAfter     time.Duration
	ReadBps      int64
	SlowFor      time.Duration
	Rows         []string
	Seed         uint64
	UDPFromStart bool
	// Deadline bounds the download (0: 100 s).
	Deadline time.Duration
}

const mb = 1 << 20

var (
	rowsLost = []string{"rome-bbr", "rome-bbr-noresume", "rome-bbr-t", "hysteria2-bbr", "hysteria2-brutal"}
	rowsUDP  = []string{"rome-bbr-auto", "rome-bbr", "hysteria2-bbr"}
	rowsRome = []string{"rome-bbr", "rome-bbr-t"}
)

const path20, path100 = "clean 20 Mbit/s 80 ms", "clean 100 Mbit/s 80 ms"

// cells are the package's experiments. The "base" cells are the same downloads undisturbed.
var cells = []Cell{
	{ID: "1", Title: "Path lost mid-download (20 Mbit/s, 80 ms; 30 MiB; old flows dropped from 8 s)", Path: path20, Size: 30 * mb, Cut: cutFlows, CutAfter: 8 * time.Second, Rows: rowsLost, Seed: 7100},
	{ID: "1base", Title: "The same download, undisturbed", Path: path20, Size: 30 * mb, Rows: append(slices.Clone(rowsLost), "rome-bbr-auto"), Seed: 7100},
	{ID: "2", Title: "UDP blocked from the start (20 Mbit/s, 80 ms)", Path: path20, UDPFromStart: true, Rows: rowsUDP, Seed: 7200},
	{ID: "3", Title: "UDP blocked mid-download (20 Mbit/s, 80 ms; 30 MiB; all UDP dropped from 8 s)", Path: path20, Size: 30 * mb, Cut: cutUDP, CutAfter: 8 * time.Second, Rows: rowsUDP, Seed: 7300, Deadline: 60 * time.Second},
	{ID: "4a", Title: "Path lost mid-download at 100 Mbit/s, 80 ms (200 MiB; old flows dropped from 8 s)", Path: path100, Size: 200 * mb, Cut: cutFlows, CutAfter: 8 * time.Second, Rows: rowsRome, Seed: 7400},
	{ID: "4abase", Title: "The same download, undisturbed", Path: path100, Size: 200 * mb, Rows: rowsRome, Seed: 7400},
	{ID: "4b", Title: "Path lost mid-download with a slow reader (20 Mbit/s, 80 ms; 40 MiB; the driver reads at 2 Mbit/s for 20 s, then freely; old flows dropped from 8 s)", Path: path20, Size: 40 * mb, Cut: cutFlows, CutAfter: 8 * time.Second, ReadBps: 2_000_000, SlowFor: 20 * time.Second, Rows: rowsRome, Seed: 7500},
	{ID: "4bbase", Title: "The same download, undisturbed", Path: path20, Size: 40 * mb, ReadBps: 2_000_000, SlowFor: 20 * time.Second, Rows: rowsRome, Seed: 7500},
}

// rows are this package's rows: romelab's, and two Rome variants.
func rows(bin, keep string) map[string]speed.Protocol {
	all := romelab.Rows(bin, keep)
	extra := strings.Fields(os.Getenv("CONT_RELAY_ARGS"))
	all["rome-bbr-noresume"] = romelab.Rome{Bin: bin, Label: "rome-bbr-noresume", LogDir: keep, ClientBBR: true, NoResume: true}
	all["rome-bbr-auto"] = romelab.Rome{Bin: bin, Label: "rome-bbr-auto", LogDir: keep, ClientBBR: true, Carrier: "auto"}
	for name, p := range all {
		if r, ok := p.(romelab.Rome); ok && len(extra) > 0 {
			r.RelayArgs = append(slices.Clone(r.RelayArgs), extra...)
			all[name] = r
		}
	}
	return all
}

// Record is one run.
type Record struct {
	Cell, Row, Path string
	Run             int
	Seed            uint64
	Variant         string `json:",omitempty"` // CONT_VARIANT: names a build under test (before and after a fix)
	// StartErr is why the row did not come up (cell 2: it could not connect).
	StartErr string `json:",omitempty"`
	Void     string `json:",omitempty"`
	Download *Download
	// CutAt is when the cut happened, in seconds after the driver's start.
	CutAt   float64 `json:",omitempty"`
	Dropped uint64  // packets the filter dropped
	// Cell 2: launch-to-ready, the first response byte after ready, and the 30 s goodput.
	ReadySeconds, ConnectSeconds, Mbit float64 `json:",omitempty"`
	BulkErr                            string  `json:",omitempty"`
	// From the Rome lab client's event log.
	Carriers   []string `json:",omitempty"` // each attach's carrier, in order
	Resumed    []bool   `json:",omitempty"` // each reattach: did the server resume the session
	StallMS    []int64  `json:",omitempty"` // each reattach's lost-to-reattached time
	FlowEvents []string `json:",omitempty"` // flow_resumed and flow_failed, with the reason
	LagP99     int64    `json:"LagP99Micros"`
	Commit     string
	Binaries   map[string]string `json:",omitempty"`
}

var bridgeSeq int

func findPath(name string) speed.Path {
	for _, p := range speed.BulkPaths() {
		if p.Name == name {
			return p
		}
	}
	panic("no path " + name)
}

func startOrigin(b *speed.Bridge) (func(), error) {
	self, _ := os.Executable()
	cmd := b.Command(b.ServerNS, self)
	cmd.Env = append(speed.CleanEnv(), roleEnv+"=origin")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	if line, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		stop()
		return nil, fmt.Errorf("origin did not start")
	}
	return stop, nil
}

// runOnce is one run of cell c for row p: a fresh bridge, origins and session.
func runOnce(c Cell, p speed.Protocol, run int) (rec Record) {
	rec = Record{Cell: c.ID, Row: p.Name(), Path: c.Path, Run: run, Seed: c.Seed + uint64(run), Variant: os.Getenv("CONT_VARIANT")}
	bridgeSeq++
	b, err := speed.StartBridge(fmt.Sprintf("c%d", bridgeSeq%10000), findPath(c.Path), rec.Seed)
	if err != nil {
		rec.StartErr = "bridge: " + err.Error()
		return rec
	}
	defer b.Close()
	g := &gate{seen: map[[5]byte]struct{}{}}
	if c.UDPFromStart {
		g.cut(cutUDP)
	}
	b.SetFilter(g.filter)
	defer func() { rec.Dropped = g.dropped.Load() }()
	for _, start := range []func() (func(), error){
		func() (func(), error) { return speed.StartOrigin(b, "cubic") },
		func() (func(), error) { return startOrigin(b) },
	} {
		stop, err := start()
		if err != nil {
			rec.StartErr = "origin: " + err.Error()
			return rec
		}
		defer stop()
	}
	var files romelab.Files
	if r, ok := p.(romelab.Rome); ok {
		r.Started = func(f romelab.Files) { files = f }
		p = r
	}
	began := time.Now()
	s, err := p.Start(b)
	if err != nil {
		rec.StartErr = fmt.Sprintf("after %.1f s: %v", time.Since(began).Seconds(), err)
		if len(rec.StartErr) > 300 {
			rec.StartErr = rec.StartErr[:300] + "…"
		}
		return rec
	}
	defer s.Stop()
	defer func() { rec.events(files.Events) }()
	before := b.Health()
	defer func() {
		h := b.Health().Since(before)
		rec.Void, rec.LagP99 = h.Void(), h.LagQuantile(0.99).Microseconds()
	}()
	if c.UDPFromStart {
		rec.blockedFromStart(b, s)
		return rec
	}
	if err := speed.CheckVia(b, s); err != nil {
		rec.StartErr = err.Error()
		return rec
	}
	job := Job{Proxy: s.Proxy, Target: s.Target, Size: c.Size, Seed: rec.Seed, ReadBps: c.ReadBps, SlowFor: c.SlowFor, Deadline: 100 * time.Second}
	if c.Deadline > 0 {
		job.Deadline = c.Deadline
	}
	spec, _ := json.Marshal(job)
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", b.ClientNS, self)
	cmd.Env = append(speed.CleanEnv(), roleEnv+"=driver", "ROMELAB_CONT_JOB="+string(spec))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := cmd.Output()
		done <- result{out, err}
	}()
	var cutAt time.Time
	var res result
	if c.Cut != cutNone {
		select {
		case res = <-done:
		case <-time.After(c.CutAfter):
			g.cut(c.Cut)
			cutAt = time.Now()
			res = <-done
		}
	} else {
		res = <-done
	}
	if res.err != nil {
		rec.Download = &Download{Err: fmt.Sprintf("driver: %v: %s", res.err, strings.TrimSpace(stderr.String())), Mismatch: -1}
		return rec
	}
	var d Download
	if err := json.Unmarshal(res.out, &d); err != nil {
		rec.Download = &Download{Err: fmt.Sprintf("driver output %q: %v", res.out, err), Mismatch: -1}
		return rec
	}
	rec.Download = &d
	if !cutAt.IsZero() {
		rec.CutAt = cutAt.Sub(time.Unix(0, d.Start)).Seconds()
	} else if c.Cut != cutNone {
		d.OK = false
		d.Err = "the download ended before the cut: " + d.Err
	}
	return rec
}

// blockedFromStart is cell 2 after the row came up: a cold connect (a restarted client, launch to the first
// response byte) and a 30 s download after a 5 s warm-up, both with the stock driver.
func (rec *Record) blockedFromStart(b *speed.Bridge, s speed.Session) {
	if err := speed.CheckVia(b, s); err != nil {
		rec.StartErr = err.Error()
		return
	}
	if s.RestartClient != nil {
		d, err := s.RestartClient(nil)
		if err != nil {
			rec.StartErr = "restart client: " + err.Error()
			return
		}
		rec.ReadySeconds = d.Seconds()
	}
	r, err := speed.Run(b, s, speed.Job{Kind: "connect", Deadline: 30 * time.Second, Sender: "cubic"})
	if err != nil {
		rec.StartErr = "connect: " + err.Error()
		return
	}
	rec.ConnectSeconds = r.Seconds
	measure := 30 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	r, err = speed.Run(b, s, speed.Job{Kind: "down", Warm: 5 * time.Second, Measure: measure, Deadline: measure + 65*time.Second, Sender: "cubic"})
	if err != nil {
		rec.BulkErr = err.Error()
		return
	}
	rec.Mbit = r.Mbit
}

// events reads the lab client's event log.
func (rec *Record) events(file string) {
	if file == "" {
		return
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		switch e["event"] {
		case "attach":
			rec.Carriers = append(rec.Carriers, fmt.Sprint(e["carrier"]))
		case "reattached":
			resumed, _ := e["resumed"].(bool)
			ms, _ := e["stall_ms"].(float64)
			rec.Resumed, rec.StallMS = append(rec.Resumed, resumed), append(rec.StallMS, int64(ms))
		case "flow_resumed":
			rec.FlowEvents = append(rec.FlowEvents, "resumed")
		case "flow_failed":
			rec.FlowEvents = append(rec.FlowEvents, "failed: "+fmt.Sprint(e["reason"]))
		}
	}
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func listed(env, id string) bool {
	v := os.Getenv(env)
	return v == "" || strings.Contains(","+v+",", ","+id+",")
}

// TestMeasure runs the cells CONT_CELLS names (comma-separated IDs) for the rows CONT_ROWS names (default: the
// cell's), CONT_RUNS times each (10; runs CONT_FIRST.. for adding runs), appending a JSON line per run to CONT_OUT.
func TestMeasure(t *testing.T) {
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" || os.Geteuid() != 0 || os.Getenv("CONT_CELLS") == "" {
		t.Skip("set CUVEN_FIELDLAB=1, FIELDLAB_BIN and CONT_CELLS and run as root (see run.sh)")
	}
	var out *os.File
	if file := os.Getenv("CONT_OUT"); file != "" {
		var err error
		if out, err = os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err != nil {
			t.Fatal(err)
		}
		defer out.Close()
	}
	all := rows(bin, os.Getenv("FIELDLAB_KEEP"))
	commit, hashes := romelab.Commit(), romelab.Hashes(bin)
	runs, first := envInt("CONT_RUNS", 10), envInt("CONT_FIRST", 1)-1
	for _, c := range cells {
		if !listed("CONT_CELLS", c.ID) {
			continue
		}
		for _, name := range c.Rows {
			if !listed("CONT_ROWS", name) {
				continue
			}
			list := []int{}
			for run := first; run < first+runs; run++ {
				list = append(list, run)
			}
			if v := os.Getenv("CONT_RUN_LIST"); v != "" { // zero-based run indices, to repeat void runs
				list = nil
				for _, part := range strings.Split(v, ",") {
					if n, err := strconv.Atoi(part); err == nil {
						list = append(list, n)
					}
				}
			}
			for _, run := range list {
				// A void run (the bridge lagged) is recorded and repeated with the same seed, at most three times.
				for attempt := 0; attempt < 4; attempt++ {
					rec := runOnce(c, all[name], run)
					rec.Commit, rec.Binaries = commit, hashes
					line, _ := json.Marshal(rec)
					if out != nil {
						_, _ = out.Write(append(line, '\n'))
					}
					rec.Binaries = nil
					short, _ := json.Marshal(rec)
					t.Logf("%s", short)
					if rec.Void == "" {
						break
					}
				}
			}
		}
	}
}

// ---- the report ----

func load(t *testing.T, glob string) []Record {
	files, _ := filepath.Glob(glob)
	slices.Sort(files)
	var recs []Record
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		for {
			var r Record
			if err := dec.Decode(&r); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			recs = append(recs, r)
		}
	}
	return recs
}

func distinct(list []string) string {
	count := map[string]int{}
	var order []string
	for _, s := range list {
		if count[s] == 0 {
			order = append(order, s)
		}
		count[s]++
	}
	var out []string
	for _, s := range order {
		out = append(out, fmt.Sprintf("%d× %s", count[s], s))
	}
	return strings.Join(out, "; ")
}

var (
	endedEarly = regexp.MustCompile(`ended after \d+ of \d+ bytes`)
	wrongByte  = regexp.MustCompile(`wrong byte at offset \d+`)
	afterTime  = regexp.MustCompile(`^after [\d.]+ s: `)
	logStamp   = regexp.MustCompile(`\d{4}[/-]\d\d[/-]\d\d[ T]\d\d:\d\d:\d\dZ?\s*|\x1b\[[0-9;]*m|"unix_ms":\d+,?`)
	ioTimeout  = regexp.MustCompile(`read tcp [\d.:]+->[\d.:]+: `)
)

// short makes an error fit a table cell and drops what differs from run to run (byte counts, times, ports).
func short(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "|", "/"), "\n", " ")
	s = endedEarly.ReplaceAllString(s, "ended early")
	s = wrongByte.ReplaceAllString(s, "wrong bytes (repeated at the resume point)")
	s = afterTime.ReplaceAllString(s, "")
	s = logStamp.ReplaceAllString(s, "")
	s = ioTimeout.ReplaceAllString(s, "read: ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// buildOrder is the order of the builds in the report, and builds says what each is.
var buildOrder = []string{"", "fixed", "fixed+buffer", "final", "final+buffer", "defaults"}

var builds = map[string]string{
	"":             "as checked out (the lead's commit 75fc329)",
	"fixed":        "relay with the resume fix (4054712), lab client with the -carrier auto fix (6c6f004)",
	"fixed+buffer": "as fixed, relay with -rome-resume-buffer-kb 24576 (d44d32d)",
	"final":        "relay of d44d32d (default buffer, 1 MiB), lab client with the slow-reader fix as well (52267c7)",
	"final+buffer": "as final, relay with -rome-resume-buffer-kb 24576",
	"defaults":     "relay and lab client of 6a5ce75: resume buffer 8 MiB per flow by default (32 MiB per session, 256 MiB per server), BBRv1 by default, lab client stream window 6 MiB (-stream-window-kb)",
}

// TestReport reads the run files CONT_IN matches and writes CONT_REPORT (Markdown tables) and CONT_REPORT.json
// (every run).
func TestReport(t *testing.T) {
	in, out := os.Getenv("CONT_IN"), os.Getenv("CONT_REPORT")
	if in == "" || out == "" {
		t.Skip("set CONT_IN and CONT_REPORT")
	}
	recs := load(t, in)
	type key struct{ cell, variant, row string }
	groups := map[key][]Record{}
	variants := map[string][]string{}
	for _, r := range recs {
		k := key{r.Cell, r.Variant, r.Row}
		groups[k] = append(groups[k], r)
		if !slices.Contains(variants[r.Cell], r.Variant) {
			variants[r.Cell] = append(variants[r.Cell], r.Variant)
		}
	}
	var b strings.Builder
	binaries := map[string]map[string]string{}
	for _, c := range cells {
		slices.SortFunc(variants[c.ID], func(a, b string) int { return slices.Index(buildOrder, a) - slices.Index(buildOrder, b) })
		for _, v := range variants[c.ID] {
			title := fmt.Sprintf("### Cell %s. %s", c.ID, c.Title)
			title += " — build: " + builds[v]
			b.WriteString(title + "\n\n")
			if c.UDPFromStart {
				b.WriteString("| Row | connected | launch to ready, s | ready to first response byte, ms | launch to first response byte, s | 30 s goodput, Mbit/s | carrier | void | why not |\n|---|---|---|---|---|---|---|---|---|\n")
			} else {
				b.WriteString("| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |\n|---|---|---|---|---|---|---|---|\n")
			}
			rowNames := slices.Clone(c.Rows)
			for k := range groups {
				if k.cell == c.ID && k.variant == v && !slices.Contains(rowNames, k.row) {
					rowNames = append(rowNames, k.row)
				}
			}
			for _, row := range rowNames {
				g := groups[key{c.ID, v, row}]
				if len(g) == 0 {
					continue
				}
				if binaries[v] == nil {
					binaries[v] = map[string]string{}
				}
				for name, h := range g[0].Binaries {
					binaries[v][name] = h
				}
				var errs, carriers []string
				void := 0
				if c.UDPFromStart {
					var ready, conn, cold, mbit []float64
					for _, r := range g {
						if r.Void != "" {
							void++
							continue
						}
						if r.StartErr != "" {
							errs = append(errs, short(r.StartErr, 110))
							continue
						}
						ready, conn, cold = append(ready, r.ReadySeconds), append(conn, r.ConnectSeconds), append(cold, r.ReadySeconds+r.ConnectSeconds)
						if r.BulkErr != "" {
							errs = append(errs, "download: "+short(r.BulkErr, 110))
						} else {
							mbit = append(mbit, r.Mbit)
						}
						carriers = append(carriers, strings.Join(r.Carriers, "→"))
					}
					f := func(v []float64, scale float64, digits int, unit string, hi bool) string {
						if len(v) == 0 {
							return "—"
						}
						return romelab.Summarize(v, 0, unit, hi).Fmt(scale, digits)
					}
					fmt.Fprintf(&b, "| %s | %d of %d | %s | %s | %s | %s | %s | %d | %s |\n", row, len(cold), len(g)-void,
						f(ready, 1, 2, "s", false), f(conn, 1000, 0, "s", false), f(cold, 1, 2, "s", false), f(mbit, 1, 2, "Mbit/s", true), distinct(carriers), void, distinct(errs))
					continue
				}
				var stalls, totals []float64
				var failedPct, failedSec []float64
				ok := 0
				for _, r := range g {
					if r.Void != "" {
						void++
						continue
					}
					carriers = append(carriers, strings.Join(r.Carriers, "→"))
					switch d := r.Download; {
					case r.StartErr != "":
						errs = append(errs, "start: "+short(r.StartErr, 110))
					case d == nil:
						errs = append(errs, "no result")
					case d.OK:
						ok++
						stalls, totals = append(stalls, d.MaxStall), append(totals, d.Seconds)
					default:
						why := short(d.Err, 90)
						for _, e := range r.FlowEvents {
							if strings.HasPrefix(e, "failed") {
								why += " (client: " + short(e, 60) + ")"
								break
							}
						}
						errs = append(errs, why)
						failedPct, failedSec = append(failedPct, 100*float64(d.Bytes)/float64(c.Size)), append(failedSec, d.Seconds)
					}
				}
				f := func(v []float64) string {
					if len(v) == 0 {
						return "—"
					}
					return romelab.Summarize(v, 0, "s", false).Fmt(1, 2)
				}
				failedAt := ""
				if len(failedPct) > 0 {
					span := func(v []float64, digits int) string {
						lo, hi := fmt.Sprintf("%.*f", digits, slices.Min(v)), fmt.Sprintf("%.*f", digits, slices.Max(v))
						if lo == hi {
							return lo
						}
						return lo + " to " + hi
					}
					failedAt = fmt.Sprintf("%s %% received, error after %s s (n=%d)", span(failedPct, 0), span(failedSec, 1), len(failedPct))
				}
				fmt.Fprintf(&b, "| %s | **%d of %d** | %s | %s | %s | %s | %d | %s |\n", row, ok, len(g)-void, f(stalls), f(totals),
					failedAt, distinct(carriers), void, distinct(errs))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("Summaries are p50 / p95 (mean [95 % CI, Student's t], n) over the runs named in the column. A void run (the bridge itself lagged: p99 above 500 µs) is counted in its column, left out of every other, and was repeated with the same seed.\n\nExecuted binaries (SHA-256) per build (each run's checkout is in the JSON; the test binary was rebuilt between batches for the orchestration and the report, its origin and driver did not change):\n\n")
	vs := make([]string, 0, len(binaries))
	for v := range binaries {
		vs = append(vs, v)
	}
	slices.SortFunc(vs, func(a, b string) int { return slices.Index(buildOrder, a) - slices.Index(buildOrder, b) })
	for _, v := range vs {
		fmt.Fprintf(&b, "- **%s**:\n", builds[v])
		names := make([]string, 0, len(binaries[v]))
		for n := range binaries[v] {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			fmt.Fprintf(&b, "  - %s: `%s`\n", n, binaries[v][n])
		}
	}
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := range recs {
		recs[i].Binaries = nil // listed once in the Markdown
	}
	data, _ := json.MarshalIndent(recs, "", " ")
	if err := os.WriteFile(out+".json", append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + b.String())
}
