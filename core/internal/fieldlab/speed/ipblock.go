//go:build fieldlab && advlab && linux

package speed

// The IP-block cells (R18 robustness, sub-track ipblock): a relay address, one address:port of it, or UDP to it is
// blocked while a transfer runs (or before the client starts), and the cell measures how each row comes back.
//
// The lab gains, all per bridge and only when a cell asks:
//
//   - a second server address (AltServerAddr) on the server namespace's TUN, routed from the client namespace, and
//     a name (RelayName) that resolves to both in both namespaces (/etc/netns/<ns>/hosts, which `ip netns exec`
//     mounts over /etc/hosts);
//   - a UDP port range the server namespace redirects to :443 (iptables REDIRECT), as Solomon's -hop-ports and
//     Hysteria 2's port hopping both document;
//   - Block: a Filter that drops what a censor's null route would, in both directions;
//   - a driver (the "ipblock" job) that keeps one inner TCP download running across the block and opens new inner
//     connections after it.
//
// The kernel of the session containers has no IPv6, so the routed /64 (-hop-prefix) cannot run here.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// labIPBlock applies the sub-track's client switches (wg/blockhop.go), all off by default, from the Solomon role's
// environment (a row's env:KEY=VALUE): CUVEN_BLOCK_HOP, CUVEN_BLOCK_HOP_EARLY, CUVEN_TERM_WATCH, CUVEN_SILENCE_PROBE
// and CUVEN_FAST_STALL, each "1" to turn on.
func labIPBlock() {
	wg.EnableBlockHop(os.Getenv("CUVEN_BLOCK_HOP") == "1")
	wg.EnableBlockHopEarly(os.Getenv("CUVEN_BLOCK_HOP_EARLY") == "1")
	wg.EnableTermWatch(os.Getenv("CUVEN_TERM_WATCH") == "1")
	wg.EnableSilenceProbe(os.Getenv("CUVEN_SILENCE_PROBE") == "1")
	if os.Getenv("CUVEN_FAST_STALL") == "1" {
		wg.EnableFastStall(true)
	}
	if file := os.Getenv("FIELDLAB_IPBLOCK_STATS"); file != "" {
		// The reactive hop's counters, one JSON line a second appended per client process: how often a run raced,
		// moved, or probed after a silence (the false-move and overhead figures).
		go func() {
			var last wg.BlockHopStats
			for {
				time.Sleep(time.Second)
				if st := wg.ReadBlockHopStats(); st != last {
					last = st
					if f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
						line, _ := json.Marshal(struct {
							PID int
							At  string
							wg.BlockHopStats
						}{os.Getpid(), time.Now().UTC().Format(time.RFC3339), st})
						_, _ = f.Write(append(line, '\n'))
						_ = f.Close()
					}
				}
			}
		}()
	}
}

// PageThink is BlockPages' pause between two page loads: the reader's time, and the silence after a burst.
var PageThink = time.Second

// BlockHopStatsFile is where a Solomon client whose row sets FIELDLAB_IPBLOCK_STATS to this path appends its
// reactive-hop counters; RunBlock clears it before a run and records its last line in BlockRun.Hop.
const BlockHopStatsFile = "/run/fieldlab-solomon-blockhop"

// AltServerAddr is the relay's second address; RelayName resolves to ServerAddr then AltServerAddr.
var AltServerAddr = netip.MustParseAddr("10.201.0.3")

// RelayName is the lab's name for the relay's two addresses.
const RelayName = "relay.fieldlab.test"

// HopFirst and HopLast are the lab's redirected UDP port range.
const (
	HopFirst = 20000
	HopLast  = 20099
)

func (b *Bridge) devs() (client, server string) {
	name := strings.TrimSuffix(strings.TrimPrefix(b.ClientNS, "fl-"), "-c")
	return "flc" + name, "fls" + name
}

// AddServerAddr gives the server namespace a second address, a (the client namespace gets the route), and makes
// RelayName resolve to ServerAddr and a in both namespaces. Call it before any process starts in them.
func (b *Bridge) AddServerAddr(a netip.Addr) error {
	client, server := b.devs()
	for _, args := range [][]string{
		{"ip", "-n", b.ServerNS, "addr", "add", a.String() + "/32", "dev", server},
		{"ip", "-n", b.ClientNS, "route", "add", a.String() + "/32", "dev", client},
	} {
		if err := run(args...); err != nil {
			return err
		}
	}
	hosts := fmt.Sprintf("127.0.0.1 localhost\n%s %s\n%s %s\n", ServerAddr, RelayName, a, RelayName)
	for _, ns := range []string{b.ClientNS, b.ServerNS} {
		dir := filepath.Join("/etc/netns", ns)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		b.cleanup = append(b.cleanup, func() { _ = os.RemoveAll(dir) })
		if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte(hosts), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// AddClientDefaultRoute gives the client namespace a default route through the bridge. The lab's namespaces have
// host routes only; a client that watches for a default interface (sing-box pauses its urltest group's periodic
// checks while it finds none: measured, no check ran in 48 s at interval 10 s) needs one to behave as on a device.
func (b *Bridge) AddClientDefaultRoute() error {
	client, _ := b.devs()
	return run("ip", "-n", b.ClientNS, "route", "add", "default", "dev", client)
}

// RedirectPorts makes the server namespace deliver UDP to ports first..last of any of its addresses to port to:
// the operator's side of port hopping (Hysteria 2's documented iptables rule; Solomon's installer does the same
// for -hop-ports).
func (b *Bridge) RedirectPorts(first, last, to int) error {
	return b.Command(b.ServerNS, "iptables", "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport",
		fmt.Sprintf("%d:%d", first, last), "-j", "REDIRECT", "--to-ports", fmt.Sprint(to)).Run()
}

// RedirectShortHeaders is RedirectPorts for packets whose first payload byte has its top bit clear: QUIC short
// header packets, which only an established connection sends. A QUIC Initial (long header) to a port of the range
// is not redirected, so the range answers no handshake: a connection can move to it, a prober finds it closed.
func (b *Bridge) RedirectShortHeaders(first, last, to int) error {
	return b.Command(b.ServerNS, "iptables", "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport",
		fmt.Sprintf("%d:%d", first, last), "-m", "u32", "--u32", "0>>22&0x3C@8>>24&0x80=0",
		"-j", "REDIRECT", "--to-ports", fmt.Sprint(to)).Run()
}

// Block is one censor rule: packets to Addr (and from it) are dropped. Proto 0 is every protocol, otherwise
// unix.IPPROTO_TCP or IPPROTO_UDP; Port 0 is every port, otherwise the server's port.
type Block struct {
	Addr  netip.Addr
	Proto byte
	Port  uint16
}

func (k Block) String() string {
	proto := map[byte]string{0: "any", unix.IPPROTO_TCP: "tcp", unix.IPPROTO_UDP: "udp"}[k.Proto]
	if k.Port == 0 {
		return fmt.Sprintf("%s %s", proto, k.Addr)
	}
	return fmt.Sprintf("%s %s:%d", proto, k.Addr, k.Port)
}

// serverSide is the server's address, protocol and port of an IPv4 packet crossing the bridge.
func serverSide(pkt []byte, up bool) (addr netip.Addr, proto byte, port uint16, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	proto = pkt[9]
	off := 16 // destination
	if !up {
		off = 12
	}
	addr = netip.AddrFrom4([4]byte(pkt[off : off+4]))
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff == 0 && len(pkt) >= ihl+4 && (proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP) {
		poff := ihl + 2
		if !up {
			poff = ihl
		}
		port = binary.BigEndian.Uint16(pkt[poff:])
	}
	return addr, proto, port, true
}

// BlockFilter drops every packet a rule matches, in both directions, without a reset.
func BlockFilter(rules ...Block) Filter {
	return func(pkt []byte, up bool, _ time.Time) (bool, bool) {
		addr, proto, port, ok := serverSide(pkt, up)
		if !ok {
			return false, false
		}
		for _, k := range rules {
			if k.Addr == addr && (k.Proto == 0 || k.Proto == proto) && (k.Port == 0 || k.Port == port) {
				return true, false
			}
		}
		return false, false
	}
}

// portTap remembers the server port of the latest client packet: the address:port a censor would have seen.
type portTap struct{ last atomic.Uint64 }

func (t *portTap) filter(pkt []byte, up bool, _ time.Time) (bool, bool) {
	if up {
		if addr, proto, port, ok := serverSide(pkt, up); ok && port != 0 && addr.Is4() {
			a := addr.As4()
			t.last.Store(uint64(binary.BigEndian.Uint32(a[:]))<<24 | uint64(proto)<<16 | uint64(port))
		}
	}
	return false, false
}

func (t *portTap) seen() (addr netip.Addr, proto byte, port uint16) {
	v := t.last.Load()
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], uint32(v>>24))
	return netip.AddrFrom4(a), byte(v >> 16), uint16(v)
}

// wireTrace sums what crossed the bridge (after the censor) per second and flow, for a run's record when
// FIELDLAB_IPBLOCK_WIRE is set: which carrier, address and port carried the bytes around the block.
type wireTrace struct {
	mu    sync.Mutex
	start time.Time
	sums  map[string]int
}

func (w *wireTrace) wrap(f Filter) Filter {
	return func(pkt []byte, up bool, now time.Time) (bool, bool) {
		if f != nil {
			if drop, reset := f(pkt, up, now); drop {
				return drop, reset
			}
		}
		if addr, proto, port, ok := serverSide(pkt, up); ok {
			dir := "down"
			if up {
				dir = "up"
			}
			key := fmt.Sprintf("%03d %s %s:%d/%d", int(now.Sub(w.start)/time.Second), dir, addr, port, proto)
			w.mu.Lock()
			w.sums[key] += len(pkt)
			w.mu.Unlock()
		}
		return false, false
	}
}

func (w *wireTrace) lines() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for k, v := range w.sums {
		out = append(out, fmt.Sprintf("%s %d", k, v))
	}
	slices.Sort(out)
	return out
}

// BlockJob is the ipblock driver's job: one inner TCP download from Start on; from BlockAt, a new inner connection
// attempt every 100 ms until one answers, then one every 500 ms; all until BlockAt+After.
type BlockJob struct {
	Proxy   string
	Target  netip.Addr
	Sender  string
	BlockAt int64 // Unix nanoseconds
	After   time.Duration
	// Attempt bounds one new connection.
	Attempt time.Duration
}

// BlockBucket is the driver's time resolution.
const BlockBucket = 100 * time.Millisecond

// blockLead is how much of the download before the block the timeline keeps.
const blockLead = 3 * time.Second

// BlockResult is what the driver saw. The timelines are bytes per BlockBucket, starting blockLead before the block.
type BlockResult struct {
	// Stream is the download that was running when the block began; Retry the downloads opened after it died (a new
	// one 250 ms after each death), which a user's retry would be.
	Stream, Retry []int64
	// StreamDied is when the first download ended with an error, in ms after the block (0: it never did; negative:
	// before the block).
	StreamDied float64
	StreamErr  string
	// FirstNew is the time from the block to the first response byte of an inner connection begun after it, in ms
	// (0: none within After). NewTried and NewOK count the attempts begun after the block and those that answered.
	FirstNew        float64
	NewTried, NewOK int
	Err             string
}

const (
	blockJobEnv = "FIELDLAB_IPBLOCK_JOB"
	block204Env = "FIELDLAB_IPBLOCK_204"
)

// Start204 serves HTTP 204 on addr in the server namespace until the bridge closes.
func (b *Bridge) Start204(addr string) error {
	cmd := b.Command(b.ServerNS, self())
	cmd.Env = append(CleanEnv(), block204Env+"="+addr)
	stop, err := startAfter(cmd, 300*time.Millisecond)
	if err != nil {
		return err
	}
	b.cleanup = append(b.cleanup, stop)
	return nil
}

// RunBlockDriver runs the ipblock driver when this process was started as one, and exits; otherwise it returns.
// A command that runs the IP-block cells calls it first in main, before RunRole.
func RunBlockDriver() {
	if addr := os.Getenv(block204Env); addr != "" {
		// The health-check target of a client-side server group (sing-box urltest): 204 to every request.
		err := http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		fmt.Fprintln(os.Stderr, "ipblock 204:", err)
		os.Exit(1)
	}
	if targets := os.Getenv(blockProbeEnv); targets != "" {
		_ = json.NewEncoder(os.Stdout).Encode(probeDrive(targets))
		os.Exit(0)
	}
	spec := os.Getenv(blockJobEnv)
	if spec == "" {
		return
	}
	var job BlockJob
	var r BlockResult
	if err := json.Unmarshal([]byte(spec), &job); err != nil {
		r.Err = err.Error()
	} else {
		r = blockDrive(job)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	os.Exit(0)
}

// blockDial is dial bounded by ctx all the way: a proxy that holds the SOCKS5 request while its tunnel is dead
// (Hysteria 2's client does) would otherwise keep an attempt, and with it the driver, past its deadline.
func blockDial(ctx context.Context, job Job, port int) (net.Conn, error) {
	if job.Proxy == "" {
		return dial(ctx, job, port)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", job.Proxy)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	err = socks5(c, netip.AddrPortFrom(job.Target, uint16(port)))
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// blockConnect is connectOnce on blockDial: one inner connection, one request, the first response byte.
func blockConnect(ctx context.Context, job Job) (time.Time, error) {
	c, err := blockDial(ctx, job, OriginBase)
	if err != nil {
		return time.Time{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := io.WriteString(c, "GET 1\n"); err != nil {
		return time.Time{}, err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return time.Time{}, err
	}
	return time.Now(), nil
}

func blockDrive(job BlockJob) BlockResult {
	blockAt := time.Unix(0, job.BlockAt)
	origin := blockAt.Add(-blockLead)
	end := blockAt.Add(job.After)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	n := int((job.After + blockLead) / BlockBucket)
	stream, retry := make([]atomic.Int64, n), make([]atomic.Int64, n)
	base := Job{Proxy: job.Proxy, Target: job.Target, Sender: job.Sender}
	// download reads one DOWN stream into line until it ends.
	download := func(line []atomic.Int64) error {
		c, err := blockDial(ctx, base, OriginBulk)
		if err != nil {
			return err
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		if _, err := io.WriteString(c, "DOWN\n"); err != nil {
			return err
		}
		buf := make([]byte, 64<<10)
		for {
			k, err := c.Read(buf)
			if i := int(time.Since(origin) / BlockBucket); k > 0 && i >= 0 && i < n {
				line[i].Add(int64(k))
			}
			if err != nil {
				return err
			}
		}
	}
	var r BlockResult
	var wg sync.WaitGroup
	wg.Go(func() {
		err := download(stream)
		if ctx.Err() != nil {
			return // the window ended with the stream alive
		}
		r.StreamDied = float64(time.Since(blockAt)) / float64(time.Millisecond)
		if r.StreamDied == 0 {
			r.StreamDied = 0.001
		}
		if err != nil {
			r.StreamErr = clip(err.Error())
		}
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(250 * time.Millisecond):
			}
			_ = download(retry)
		}
	})
	// New inner connections after the block.
	var mu sync.Mutex
	var first time.Time
	tried, ok := 0, 0
	select {
	case <-ctx.Done():
	case <-time.After(time.Until(blockAt)):
	}
	var probes sync.WaitGroup
	for ctx.Err() == nil {
		mu.Lock()
		tried++
		answered := !first.IsZero()
		mu.Unlock()
		probes.Add(1)
		go func() {
			defer probes.Done()
			actx, cancel := context.WithTimeout(ctx, job.Attempt)
			defer cancel()
			at, err := blockConnect(actx, base)
			if err != nil {
				return
			}
			mu.Lock()
			ok++
			if first.IsZero() || at.Before(first) {
				first = at
			}
			mu.Unlock()
		}()
		wait := 100 * time.Millisecond
		if answered {
			wait = 500 * time.Millisecond
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	probes.Wait()
	wg.Wait()
	r.NewTried, r.NewOK = tried, ok
	if !first.IsZero() {
		r.FirstNew = float64(first.Sub(blockAt)) / float64(time.Millisecond)
	}
	for i := range n {
		r.Stream = append(r.Stream, stream[i].Load())
		r.Retry = append(r.Retry, retry[i].Load())
	}
	return r
}

// BlockRow is one row of an IP-block cell: a protocol and what the lab must set up for it before it starts.
type BlockRow struct {
	Protocol Protocol
	// Prepare runs on the fresh bridge before the origin and the protocol start (RedirectPorts for a port hopper).
	Prepare func(b *Bridge) error
}

// BlockKind names the censor's action.
type BlockKind string

const (
	// BlockPort drops TCP and UDP to the address and port the client's latest packet went to.
	BlockPort BlockKind = "port"
	// BlockAddr drops everything to ServerAddr; AltServerAddr stays reachable.
	BlockAddr BlockKind = "addr"
	// BlockUDP drops UDP to ServerAddr and AltServerAddr; TCP passes.
	BlockUDP BlockKind = "udp"
	// BlockCold is BlockAddr in force before the client starts.
	BlockCold BlockKind = "cold"
	// BlockNone blocks nothing: the same download and new connections for the window on the path as it is, to count
	// what the reactive hop does when there is no block (its false moves on a lossy path) and what it costs.
	BlockNone BlockKind = "none"
	// BlockPages blocks nothing either and loads pages (50 hosts, 1–200 KB each) for the window, PageThink apart:
	// bursts with silences between them, the pattern the silence probe reacts to.
	BlockPages BlockKind = "pages"
)

// BlockRun is one run of an IP-block cell.
type BlockRun struct {
	Row, Kind string
	// WarmSeconds is how long the download ran before the block.
	WarmSeconds float64 `json:",omitempty"`
	// Path is the path class's key (empty in the first runs: clean).
	Path  string `json:",omitempty"`
	Index int
	Seed  uint64
	// At is when the run began; Version the row's build (Solomon: the checkout's commit; a rival: its source pin).
	At, Version string `json:",omitempty"`
	// Rule is the censor's rule as applied.
	Rule string
	// RecoverMs is the block to the first response byte of a new inner connection begun after it (BlockCold: the
	// client's launch to the first response byte). Penalty (the window) when none came: Recovered is false.
	RecoverMs float64
	Recovered bool
	// StallMs is the longest silence of inner download bytes in the window after the block (the running stream and
	// its retries together); MB what they carried in the window; Survived whether the stream that was running at
	// the block was still delivering at the window's end.
	StallMs  float64
	MB       float64
	Survived bool
	// PreMbit is the running stream's goodput in the second before the block (a run with none is void).
	PreMbit float64
	// Availability is the share of new inner connection attempts in the window that answered.
	Availability float64
	// Pages and PageSeconds are BlockPages' count of pages loaded in the window and their mean load time.
	Pages       int     `json:",omitempty"`
	PageSeconds float64 `json:",omitempty"`
	// Hop is the Solomon client's reactive-hop counters at the end of the run (FIELDLAB_IPBLOCK_STATS in the row's
	// env names the file the client appends them to).
	Hop json.RawMessage `json:",omitempty"`
	// ClientCPU is the CPU seconds of the row's processes in the client namespace over the run, ClientPeakRSS their
	// peak resident memory in bytes (the largest VmHWM).
	ClientCPU     float64 `json:",omitempty"`
	ClientPeakRSS int64   `json:",omitempty"`
	// Session is the Solomon client's carrier log for the run; Void and Err say why a run does not count (harness)
	// or failed (the row's own failure, which counts at the penalty).
	Session   string `json:",omitempty"`
	Void, Err string `json:",omitempty"`
	Detail    *BlockResult
	// Wire is the per-second, per-flow byte count on the bridge (FIELDLAB_IPBLOCK_WIRE).
	Wire []string `json:",omitempty"`
}

// BlockSettings are an IP-block cell's parameters.
type BlockSettings struct {
	Sender string
	// Warm is how long the download runs before the block; After the window measured after it.
	Warm, After time.Duration
}

func runBlockDriver(b *Bridge, s Session, job BlockJob) (BlockResult, error) {
	job.Proxy, job.Target = s.Proxy, s.Target
	spec, err := json.Marshal(job)
	if err != nil {
		return BlockResult{}, err
	}
	wait := time.Until(time.Unix(0, job.BlockAt)) + job.After + 30*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	args := NamespaceArgs(b.ClientNS, self())
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(CleanEnv(), blockJobEnv+"="+string(spec))
	out, err := cmd.Output()
	if err != nil {
		return BlockResult{}, fmt.Errorf("ipblock driver: %v", err)
	}
	var r BlockResult
	if err := json.Unmarshal(out, &r); err != nil {
		return BlockResult{}, fmt.Errorf("ipblock driver output %q: %v", clip(string(out)), err)
	}
	if r.Err != "" {
		return r, errors.New(r.Err)
	}
	return r, nil
}

// RunBlock runs one run of kind for row on path.
func RunBlock(path Path, row BlockRow, kind BlockKind, set BlockSettings, index int, seed uint64) (out BlockRun) {
	out = BlockRun{Row: row.Protocol.Name(), Kind: string(kind), Index: index, Seed: seed, At: time.Now().UTC().Format(time.RFC3339)}
	if v, ok := row.Protocol.(Versioner); ok {
		out.Version = v.Version()
	}
	_ = os.Remove(CarrierStateFile)
	_ = os.Remove(BlockHopStatsFile)
	fail := func(err error) BlockRun {
		var h errHarness
		var ce ConnectError
		if errors.As(err, &h) && !errors.As(err, &ce) {
			out.Void = clip(err.Error())
		} else {
			out.Err = clip(err.Error())
			out.RecoverMs, out.StallMs = float64(set.After/time.Millisecond), float64(set.After/time.Millisecond)
		}
		return out
	}
	bridgeSeq++
	b, err := StartBridge(fmt.Sprintf("r%d", bridgeSeq%10000), path, seed)
	if err != nil {
		return fail(harness(err))
	}
	defer b.Close()
	if _, err := b.SetDefaultSender(set.Sender); err != nil {
		return fail(harness(err))
	}
	if err := b.AddServerAddr(AltServerAddr); err != nil {
		return fail(harness(err))
	}
	if row.Prepare != nil {
		if err := row.Prepare(b); err != nil {
			return fail(harness(fmt.Errorf("prepare: %w", err)))
		}
	}
	stopOrigin, err := StartOrigin(b, set.Sender)
	if err != nil {
		return fail(harness(err))
	}
	defer stopOrigin()
	s, err := row.Protocol.Start(b)
	if err != nil {
		return fail(harness(fmt.Errorf("start %s: %w", row.Protocol.Name(), err)))
	}
	defer s.Stop()
	if err := CheckVia(b, s); err != nil {
		return fail(harness(fmt.Errorf("before the block: %w", err)))
	}
	defer func() {
		if log, err := os.ReadFile(CarrierStateFile); err == nil {
			out.Session = strings.Join(strings.Fields(strings.ReplaceAll(string(log), "\n", " | ")), " ")
		}
		// The row's client-side processes while they still run: CPU seconds and peak RSS (the harness's own roles
		// excluded), for the prototype's cost against the same row without it.
		out.ClientCPU, out.ClientPeakRSS = nsUsage(b.ClientNS)
		if raw, err := os.ReadFile(BlockHopStatsFile); err == nil {
			if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) > 0 && json.Valid([]byte(lines[len(lines)-1])) {
				out.Hop = json.RawMessage(lines[len(lines)-1])
			}
		}
	}()
	before := b.Health()
	attempt := max(time.Second, 4*(path.Up.Delay+path.Down.Delay))
	window := float64(set.After / time.Millisecond)
	if kind == BlockCold {
		rule := Block{Addr: ServerAddr}
		out.Rule = rule.String() + ", before the client starts"
		b.SetFilter(BlockFilter(rule))
		launch := time.Now()
		if s.RestartClient == nil {
			return fail(harness(errors.New("the row has no client to restart")))
		}
		if _, err := s.RestartClient(nil); err != nil {
			// The same client started on this bridge before the block, so a start that fails now is the row's:
			// a client that gives up when its first address does not answer.
			return fail(ConnectError{fmt.Errorf("client start with the first address blocked: %w", err)})
		}
		job := Job{Kind: "connect", Deadline: attempt, Sender: set.Sender}
		deadline := launch.Add(set.After)
		won := make(chan time.Time, 1)
		var wg sync.WaitGroup
		defer wg.Wait()
		for time.Now().Before(deadline) {
			wg.Go(func() {
				if r, err := Run(b, s, job); err == nil {
					select {
					case won <- time.Unix(0, r.End):
					default:
					}
				}
			})
			select {
			case end := <-won:
				out.RecoverMs, out.Recovered = float64(end.Sub(launch))/float64(time.Millisecond), true
				out.Availability = 1
				return out
			case <-time.After(100 * time.Millisecond):
			}
		}
		out.RecoverMs, out.StallMs = window, window
		out.Err = "no inner connection within the window"
		return out
	}
	if kind == BlockPages {
		out.Rule = "none"
		deadline := time.Now().Add(set.After)
		var total float64
		for i := 0; time.Now().Before(deadline); i++ {
			r, err := Run(b, s, Job{Kind: "page", Seed: seed*1000 + uint64(i), Hosts: 50, Deadline: 60 * time.Second, Sender: set.Sender})
			if err != nil {
				out.Err = clip(err.Error())
				break
			}
			out.Pages++
			total += r.Seconds
			time.Sleep(PageThink)
		}
		if out.Pages > 0 {
			out.PageSeconds = total / float64(out.Pages)
		}
		if health := b.Health().Since(before); health.Overflow > 0 {
			return fail(harness(fmt.Errorf("void: the bridge dropped %d packets of its own", health.Overflow)))
		}
		out.Recovered, out.Availability = out.Err == "", 1
		return out
	}
	tap := &portTap{}
	blockAt := time.Now().Add(set.Warm)
	// The wire trace starts 3 s before the block: second 003 is the block's.
	wire := &wireTrace{start: blockAt.Add(-3 * time.Second), sums: map[string]int{}}
	traced := os.Getenv("FIELDLAB_IPBLOCK_WIRE") != ""
	install := func(f Filter) {
		if traced {
			f = wire.wrap(f)
		}
		b.SetFilter(f)
	}
	install(tap.filter)
	defer func() {
		if traced {
			out.Wire = wire.lines()
		}
	}()
	done := make(chan struct{})
	var res BlockResult
	var derr error
	go func() {
		defer close(done)
		res, derr = runBlockDriver(b, s, BlockJob{Sender: set.Sender, BlockAt: blockAt.UnixNano(), After: set.After, Attempt: attempt})
	}()
	time.Sleep(time.Until(blockAt))
	var rules []Block
	switch kind {
	case BlockPort:
		addr, _, port := tap.seen()
		if port == 0 {
			addr, port = ServerAddr, 443
		}
		rules = []Block{{Addr: addr, Port: port}}
	case BlockAddr:
		rules = []Block{{Addr: ServerAddr}}
	case BlockUDP:
		rules = []Block{{Addr: ServerAddr, Proto: unix.IPPROTO_UDP}, {Addr: AltServerAddr, Proto: unix.IPPROTO_UDP}}
	case BlockNone:
	default:
		return fail(harness(fmt.Errorf("unknown block %q", kind)))
	}
	install(BlockFilter(rules...))
	if len(rules) == 0 {
		out.Rule = "none"
	}
	for _, k := range rules {
		out.Rule = strings.TrimPrefix(out.Rule+"; "+k.String(), "; ")
	}
	<-done
	if derr != nil {
		return fail(harness(derr))
	}
	out.Detail = &res
	health := b.Health().Since(before)
	if health.Overflow > 0 {
		return fail(harness(fmt.Errorf("void: the bridge dropped %d packets of its own", health.Overflow)))
	}
	lead := int(blockLead / BlockBucket)
	var pre int64
	for _, v := range res.Stream[lead-10 : lead] {
		pre += v
	}
	out.PreMbit = float64(pre) * 8 / 1e6
	if pre == 0 {
		return fail(harness(errors.New("void: the download carried nothing in the second before the block")))
	}
	var total int64
	silent, longest := 0, 0
	for i := lead; i < len(res.Stream); i++ {
		v := res.Stream[i] + res.Retry[i]
		total += v
		if v == 0 {
			silent++
			longest = max(longest, silent)
		} else {
			silent = 0
		}
	}
	out.MB = float64(total) / 1e6
	out.StallMs = float64(longest) * float64(BlockBucket/time.Millisecond)
	var tail int64
	for _, v := range res.Stream[len(res.Stream)-20:] {
		tail += v
	}
	out.Survived = res.StreamDied == 0 && tail > 0
	if res.NewTried > 0 {
		out.Availability = float64(res.NewOK) / float64(res.NewTried)
	}
	if res.FirstNew > 0 {
		out.RecoverMs, out.Recovered = res.FirstNew, true
	} else {
		out.RecoverMs = window
		out.Err = "no new inner connection within the window"
	}
	return out
}

const blockProbeEnv = "FIELDLAB_IPBLOCK_PROBE"

// ProbeRun is one active-probe run against a row: for each UDP port probed on the relay's address, whether a QUIC
// long-header packet of an unknown version (which every QUIC stack must answer with Version Negotiation, RFC 9000
// §6) got any answer within a second. It says which ports a prober finds a QUIC server on.
type ProbeRun struct {
	Row, At, Version string
	// Answered maps "address:port" to the size of the first answer (0: silence).
	Answered  map[string]int
	Void, Err string `json:",omitempty"`
}

// versionProbe is a 1200-byte QUIC long-header packet with a version no stack speaks.
func versionProbe() []byte {
	p := make([]byte, 1200)
	_, _ = rand.Read(p)
	p[0] = 0xc0 | p[0]&0x0f
	binary.BigEndian.PutUint32(p[1:], 0x1a2a3a4a)
	p[5] = 8  // destination connection ID length
	p[14] = 8 // source connection ID length
	return p
}

func probeDrive(spec string) map[string]int {
	out := map[string]int{}
	for _, target := range strings.Split(spec, ",") {
		out[target] = 0
		c, err := net.DialTimeout("udp4", target, time.Second)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write(versionProbe()); err == nil {
			buf := make([]byte, 2048)
			if n, err := c.Read(buf); err == nil {
				out[target] = n
			}
		}
		_ = c.Close()
	}
	return out
}

// RunProbe starts row on a fresh bridge and probes the relay's port 443 and ports of the redirected range from the
// client namespace.
func RunProbe(path Path, row BlockRow, seed uint64, ports []int) (out ProbeRun) {
	out = ProbeRun{Row: row.Protocol.Name(), At: time.Now().UTC().Format(time.RFC3339)}
	if v, ok := row.Protocol.(Versioner); ok {
		out.Version = v.Version()
	}
	bridgeSeq++
	b, err := StartBridge(fmt.Sprintf("r%d", bridgeSeq%10000), path, seed)
	if err != nil {
		out.Void = clip(err.Error())
		return out
	}
	defer b.Close()
	if err := b.AddServerAddr(AltServerAddr); err != nil {
		out.Void = clip(err.Error())
		return out
	}
	if row.Prepare != nil {
		if err := row.Prepare(b); err != nil {
			out.Void = clip(err.Error())
			return out
		}
	}
	stopOrigin, err := StartOrigin(b, "")
	if err != nil {
		out.Void = clip(err.Error())
		return out
	}
	defer stopOrigin()
	s, err := row.Protocol.Start(b)
	if err != nil {
		out.Err = clip(err.Error())
		return out
	}
	defer s.Stop()
	var targets []string
	for _, port := range ports {
		targets = append(targets, netip.AddrPortFrom(ServerAddr, uint16(port)).String())
	}
	args := NamespaceArgs(b.ClientNS, self())
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(CleanEnv(), blockProbeEnv+"="+strings.Join(targets, ","))
	raw, err := cmd.Output()
	if err != nil {
		out.Void = clip(err.Error())
		return out
	}
	if err := json.Unmarshal(raw, &out.Answered); err != nil {
		out.Void = clip(err.Error())
	}
	return out
}
