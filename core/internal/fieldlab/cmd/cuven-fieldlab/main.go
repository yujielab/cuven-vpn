//go:build fieldlab && advlab

// Command cuven-fieldlab runs DESIGN18's field matrix in a session container:
// every row's server and client as separate unprivileged processes on
// loopback, with fieldlab's impairment proxy between them.
//
//	go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-fieldlab run -cell bulk -n 10 -out DIR
//	go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-fieldlab fetch
//
// "serve" and "client" are the helper processes run starts; they are not for
// direct use. Nothing leaves the container: every socket is on 127.0.0.1, and
// fetch only downloads pinned releases.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cuven-fieldlab run|render|fetch|serve|client ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "fetch":
		err = fetch()
	case "serve":
		err = serve(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	case "render":
		err = render(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-fieldlab:", err)
		os.Exit(1)
	}
}

// render re-renders scorecards from their JSON with this build's verdict
// rules: each cell's comparisons are recomputed from the same runs, the
// cells are merged into one scorecard (the first one's provenance; each
// file's commit must match), and note is added to the method.
func render(args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	out := fs.String("out", "", "Markdown output (default stdout)")
	note := fs.String("note", "", "a note appended to the method")
	title := fs.String("title", "", "a heading above the scorecard")
	label := fs.String("label", "", "a label stamped into every cell's heading (e.g. a baseline's)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var sc *fieldlab.Scorecard
	for _, path := range fs.Args() {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var one fieldlab.Scorecard
		if err := json.Unmarshal(b, &one); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		cells := one.Cells
		if sc == nil {
			sc = &one
			sc.Cells = nil
		} else if one.Commit != sc.Commit {
			return fmt.Errorf("%s: commit %s, the first file's is %s", path, one.Commit, sc.Commit)
		}
		sc.Diagnostics = append(sc.Diagnostics, one.Diagnostics...)
		for _, c := range cells {
			c.Path = blackHoleName(c.Path)
			if *label != "" {
				c.Name = "[" + *label + "] " + c.Name
			}
			c.Finish()
			sc.Cells = append(sc.Cells, c)
		}
	}
	if sc == nil {
		return errors.New("render needs scorecard JSON files")
	}
	if *note != "" {
		sc.Method += " " + *note
	}
	md := sc.Markdown()
	if *title != "" {
		md = "## " + *title + "\n\n" + md
	}
	if *out == "" {
		fmt.Print(md)
		return nil
	}
	return os.WriteFile(*out, []byte(md), 0o644)
}

// hostIPv4 is the host's first non-loopback IPv4 address: a TCP-TERM relay
// dials the bulk server there, which the client's inner stack can route to
// (it does not route 127/8 out of its NIC).
func hostIPv4() (netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if p, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(p.IP); ok && ip.Unmap().Is4() && !ip.IsLoopback() {
				return ip.Unmap(), nil
			}
		}
	}
	return netip.Addr{}, errors.New("no non-loopback IPv4 address for the TCP-TERM bulk server")
}

// uploadFallback replaces an upload whose in-band result the tunnel did not
// deliver with the server's out-of-band copy from dir (flagged later by the
// usual rules), or, when there is none either, with "no data" at 0.
func uploadFallback(t fieldlab.Transfer, dir string) fieldlab.Transfer {
	if !strings.HasPrefix(t.Failure, "no upload result") {
		return t
	}
	if oob, ok := fieldlab.ReadUploadResult(dir); ok {
		oob.Source = "out-of-band"
		return oob
	}
	return fieldlab.Transfer{Failure: "no data: no upload result in band or out of band (" + t.Failure + ")"}
}

// mtuInName matches the path MTU a path's name states.
var mtuInName = regexp.MustCompile(`path MTU (\d+)`)

// blackHoleName names a path below a 1500-byte MTU that drops oversize
// packets (no fragmenting) a PMTU black hole, for JSON written before paths
// said so.
func blackHoleName(path string) string {
	m := mtuInName.FindStringSubmatch(path)
	if m == nil || strings.Contains(path, "fragment") || strings.Contains(path, "black hole") {
		return path
	}
	if n, _ := strconv.Atoi(m[1]); n < fieldlab.DefaultMTU {
		return path + " (PMTU black hole both ways, no ICMP)"
	}
	return path
}

func fetch() error {
	all, err := fieldlab.Artifacts()
	if err != nil {
		return err
	}
	for _, a := range all {
		path, err := fieldlab.Fetch(a)
		if err != nil {
			return err
		}
		fmt.Printf("%s %s verified %s\n", a.Name, a.Version, path)
	}
	return nil
}

// serve is the server helper: the WireGuard server with the bulk service,
// and with -relay Solomon's relay in front of it.
func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	setupPath := fs.String("setup", "", "setup file")
	relay := fs.Bool("relay", false, "run Solomon's relay in front of the WireGuard server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := fieldlab.LoadWGSetup(*setupPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fieldlab.ServeWireGuard(ctx, s, *relay, func() { fmt.Println("ready") })
}

// client is the client helper: it opens the row's tunnel, downloads the bulk
// stream and prints the transfer as JSON.
func client(args []string) (err error) {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	setupPath := fs.String("setup", "", "setup file")
	proto := fs.String("proto", "", "solomon or wireguard")
	carrier := fs.String("carrier", "https3", "Solomon's carrier: https3 or tcp")
	level := fs.Int("obfuscation", 0, "Solomon's cover level: 0 关闭, 1 平衡, 2 强")
	warmup := fs.Duration("warmup", 3*time.Second, "unmeasured start")
	span := fs.Duration("span", 10*time.Second, "measured span")
	direction := fs.String("direction", "down", "down or up")
	lossRepair := fs.Bool("lossrepair", false, "Solomon: turn on the client's loss repair (shield's LOSSY-1)")
	trm := fs.Bool("trm", false, "Solomon: ask for TCP-TERM and dial the host bulk server")
	trmBBR3 := fs.Bool("trm-bbr3", false, "Solomon with -trm: upload with BBRv3 (lab), not BBRv1")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := fieldlab.LoadWGSetup(*setupPath)
	if err != nil {
		return err
	}
	if *proto != "wireguard" && *proto != "solomon" {
		return fmt.Errorf("unknown protocol %q", *proto)
	}
	if *direction != "down" && *direction != "up" {
		return fmt.Errorf("unknown direction %q", *direction)
	}
	if *proto == "solomon" && os.Getenv(noGSOEnv) != "true" {
		// iOS has no UDP GSO; the runner sets this, and a run without it
		// would measure a Linux-only offload (lead, 2026-12-07).
		return fmt.Errorf("%s=true is not set: Solomon's client would send with UDP GSO, which iOS lacks", noGSOEnv)
	}
	// The harness steps are done: from here a crash or exit is the row's.
	fmt.Fprintln(os.Stderr, fieldlab.TunnelMarker)
	// From here on a failure is the tunnel's, not the harness's: the run is
	// reported (exit 0) as a flagged transfer of zero bytes. That includes a
	// panic in the row's own client code on this goroutine.
	flagged := func(cause string, err error) error {
		return json.NewEncoder(os.Stdout).Encode(fieldlab.Transfer{Failure: cause + ": " + err.Error()})
	}
	defer func() {
		if r := recover(); r != nil {
			err = flagged("client crashed", fmt.Errorf("%v", r))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var st *fieldlab.Stack
	var closeFn func()
	switch *proto {
	case "wireguard":
		st, closeFn, err = fieldlab.BareWireGuardClient(s)
	case "solomon":
		c := wg.CarrierHTTPS3
		if *carrier == "tcp" {
			c = wg.CarrierTCP
		}
		st, closeFn, err = fieldlab.SolomonClient(ctx, s, fieldlab.SolomonOptions{Carriers: []wg.Carrier{c}, Obfuscation: *level, LossRepair: *lossRepair, TCPTermination: *trm, TCPTermBBR3: *trmBBR3})
	}
	if err != nil {
		return flagged("tunnel did not come up", err)
	}
	defer closeFn()
	defer func() { fieldlab.WriteTCPStats(s.ResultDir, fieldlab.ClientTCPFile, st.TCPStats()) }()
	target := netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort)
	if *trm {
		if target, err = netip.ParseAddrPort(s.HostBulk); err != nil {
			return err
		}
	}
	var conn net.Conn
	for attempt := 0; ; attempt++ {
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err = st.Dial(dctx, target)
		dcancel()
		if err == nil || attempt == 5 {
			break
		}
	}
	if err != nil {
		return flagged("tunnel did not carry a connection", err)
	}
	defer conn.Close()
	if os.Getenv("CUVEN_FIELDLAB_RTTPROBE") != "" {
		// Diagnostic: the inner round trip under load, as the time to open
		// a second TCP connection through the tunnel during the download.
		go func() {
			time.Sleep(*warmup + 2*time.Second)
			for range 5 {
				start := time.Now()
				c2, err := st.Dial(ctx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
				if err == nil {
					fmt.Fprintf(os.Stderr, "inner rtt under load: %v\n", time.Since(start).Round(time.Millisecond))
					c2.Close()
				}
				time.Sleep(time.Second)
			}
		}()
	}
	measure := fieldlab.Download
	if *direction == "up" {
		measure = fieldlab.Upload
	}
	t, err := measure(conn, *warmup, *span)
	if errors.Is(err, fieldlab.ErrNoData) {
		return flagged("no data", err)
	}
	if errors.Is(err, fieldlab.ErrNoUploadResult) {
		return flagged("no upload result", err) // the runner reads the out-of-band copy
	}
	if *direction == "up" {
		t.Source = "in-band"
	}
	if err != nil {
		return flagged("connection failed", err)
	}
	return json.NewEncoder(os.Stdout).Encode(t)
}

// newPath is rate Mbit/s each way, rtt round trip (half each way), loss each
// way, and a drop-tail queue of bdps bandwidth-delay products (rate × RTT).
func newPath(name string, mbps float64, rtt time.Duration, loss, bdps float64, mtu int) fieldlab.Path {
	rate := int64(mbps * 1e6)
	queue := max(int(float64(rate)/8*rtt.Seconds()*bdps), 64<<10)
	c := emulate.Config{RateBps: rate, Delay: rtt / 2, Loss: loss, QueueBytes: queue}
	if mtu == 0 {
		mtu = fieldlab.DefaultMTU
	}
	return fieldlab.Path{Name: fmt.Sprintf("%s: %.0f Mbit/s, %v RTT, %.1f %% loss each way, drop-tail queue = %g BDP, path MTU %d",
		name, mbps, rtt, 100*loss, bdps, mtu), Up: c, Down: c, MTU: mtu}
}

// paths are the default cells' paths by key (DESIGN18 §2.1): 20 Mbit/s each
// way with 80 ms RTT, clean and with 3 % random loss each way, behind a
// drop-tail queue of one bandwidth-delay product and a 1500-byte path MTU;
// the clean path with a 3 BDP queue, since unpaced senders lose bursts at 1
// BDP (R3); and the clean path with a 1400-byte MTU, as on many cellular
// links, where the HTTPS/3 carrier cannot fit a full envelope in a datagram:
// once as a strict PMTU black hole (no ICMP, no fragmentation: the worst
// case) and once delivering oversize packets as two fragments (R4).
var paths = []struct {
	key  string
	path fieldlab.Path
}{
	{"clean", newPath("clean", 20, 80*time.Millisecond, 0, 1, 0)},
	{"deep-queue", newPath("deep queue", 20, 80*time.Millisecond, 0, 3, 0)},
	{"blackhole-1400", newPath("1400 B path, PMTU black hole both ways (no ICMP)", 20, 80*time.Millisecond, 0, 1, 1400)},
	{"fragment-1400", fragmenting(newPath("1400 B path, fragmenting", 20, 80*time.Millisecond, 0, 1, 1400))},
	{"loss-3", newPath("3 % loss", 20, 80*time.Millisecond, 0.03, 1, 0)},
	{"loss-1", newPath("1 % loss", 20, 80*time.Millisecond, 0.01, 1, 0)},
	// A9 security cells: the clean path with an attacker on it.
	{"inject-garbage", injecting(newPath("clean + blind injection", 20, 80*time.Millisecond, 0, 1, 0), "garbage")},
	{"inject-replay", injecting(newPath("clean + replay", 20, 80*time.Millisecond, 0, 1, 0), "replay")},
}

func injecting(p fieldlab.Path, kind string) fieldlab.Path {
	p.Inject = kind
	switch kind {
	case "garbage":
		p.Name += ", an attacker sends a random datagram to each endpoint every 10 ms from its peer's address and port"
	case "replay":
		p.Name += ", an attacker replays every datagram 10 ms later"
	}
	return p
}

func fragmenting(p fieldlab.Path) fieldlab.Path {
	p.Fragment = true
	p.Name += ", oversize packets sent as two IPv4 fragments"
	return p
}

// clientOffloads names the Linux-only offloads the client helpers use that
// iOS lacks (lead, 2026-12-07); every scorecard's method states it.
const clientOffloads = "No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO " +
	"(QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses " +
	"fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep " +
	"their Linux defaults."

// noGSOEnv turns off quic-go's UDP GSO (vendor quic-go internal/udp).
const noGSOEnv = "QUIC_GO_DISABLE_GSO"

// pathKind says how every path in this runner is made (R3: until the move to
// dns's bridge, every figure carries it).
const pathKind = "loopback UDP proxy, gVisor inner TCP"

type rowSpec struct {
	key                                   string // -rows selects by key
	protocol, mode, version, config, note string
	clientArgs                            []string
	relay, reference                      bool
	mtu                                   int
	clamp                                 int  // inner TCP MTU at both ends; 0: the tunnel's
	split                                 bool // the relay offers Split envelopes (-split-envelopes)
	fec                                   bool // loss repair: the relay's -fec and the client's lossrepair
	trm                                   bool // TCP-TERM: the relay terminates the inner TCP itself
	bbr3                                  bool // BBRv3 as the outer controller both ways (lab only, before its gate)
	trmBBR3                               bool // TCP-TERM's upload on BBRv3 (lab)
	notRun                                string
}

func rows(b build) []rowSpec {
	hy := "rival rows run in tlab's container (this session's permission check refuses executing downloaded " +
		"third-party binaries); not yet joined to this scorecard"
	hyVersion := "app/v2.14.0 (c2b181e, built from source by tlab)"
	wgVersion := "wireguard-go " + b.dep("golang.zx2c4.com/wireguard")
	return []rowSpec{
		{key: "solomon", protocol: "Solomon", mode: "标准, HTTPS/3, cover 平衡", version: b.commit, relay: true, reference: true,
			mtu: fieldlab.SolomonMTU, note: "app default",
			config: "core/wg.Open as the app starts it: HTTPS/3 carrier, cover level 1 平衡 (the app's default, " +
				"VPNProfile.swift), default bucket padding, MTU 1280 (VPNProfile.swift); relay = cuventransport.ServeHTTPSRelay",
			clientArgs: []string{"-proto", "solomon", "-carrier", "https3", "-obfuscation", "1"}},
		{key: "solomon-off", protocol: "Solomon", mode: "标准, HTTPS/3, cover 关闭", version: b.commit, relay: true,
			mtu: fieldlab.SolomonMTU, note: "non-default user setting",
			config:     "as the reference row with cover level 0 关闭",
			clientArgs: []string{"-proto", "solomon", "-carrier", "https3", "-obfuscation", "0"}},
		{key: "wireguard", protocol: "WireGuard", mode: "userspace, MTU 1420", version: wgVersion, mtu: fieldlab.WireGuardMTU,
			config:     "wireguard-go device, default settings, MTU 1420 (wg-quick's default)",
			clientArgs: []string{"-proto", "wireguard"}},
		{key: "wireguard-1280", protocol: "WireGuard", mode: "userspace, MTU 1280", version: wgVersion, mtu: fieldlab.SolomonMTU,
			note: "non-default, MTU matched to Solomon's", config: "as above with MTU 1280",
			clientArgs: []string{"-proto", "wireguard"}},
		{key: "hysteria-brutal", protocol: "Hysteria 2", mode: "Brutal, rate = path rate (best case)", version: hyVersion, notRun: hy,
			config: "docs (v2.hysteria.network, Full Client Config): `bandwidth: {up, down}` set to the path rate selects Brutal"},
		{key: "hysteria-bbr", protocol: "Hysteria 2", mode: "BBR (no bandwidth)", version: hyVersion, notRun: hy,
			config: "docs: omitting `bandwidth` on the client uses BBR"},
	}
}

// rowTokens splits -rows on commas, re-joining a parametrised row's
// parameters: "solomon:mtu=1340,cover=2,wireguard" is two rows.
func rowTokens(list string) []string {
	var out []string
	for _, t := range strings.Split(list, ",") {
		if n := len(out); n > 0 && strings.Contains(out[n-1], ":") && strings.Contains(t, "=") && !strings.Contains(t, ":") {
			out[n-1] += "," + t
			continue
		}
		out = append(out, t)
	}
	return out
}

// rowFor returns the row named by tok: a fixed key from rows, or a
// parametrised "solomon:" or "wireguard:" row. Parameters: mtu=<inner MTU>
// (both), cover=0|1|2 (Solomon's 关闭/平衡/强), carrier=https3 (Solomon; the
// TCP carrier needs a TCP path, which the UDP proxy cannot give), ref=1 (make
// it the reference row). The mode and config text come from the parameters.
func rowFor(b build, tok string) (rowSpec, error) {
	base, params, ok := strings.Cut(tok, ":")
	all := rows(b)
	for _, r := range all {
		if r.key == base {
			if !ok {
				return r, nil
			}
			break
		}
	}
	if !ok {
		return rowSpec{}, fmt.Errorf("no row %q", tok)
	}
	var r rowSpec
	switch base {
	case "solomon":
		r = all[0]
	case "wireguard":
		r = all[2]
	default:
		return rowSpec{}, fmt.Errorf("row %q: only solomon: and wireguard: take parameters", tok)
	}
	r.key, r.reference, r.note = tok, false, "parametrised row"
	cover, carrier := 1, "https3"
	seen := map[string]bool{}
	for _, kv := range strings.Split(params, ",") {
		k, v, _ := strings.Cut(kv, "=")
		if seen[k] {
			return rowSpec{}, fmt.Errorf("row %q: parameter %q given twice", tok, k)
		}
		seen[k] = true
		n, err := strconv.Atoi(v)
		switch {
		case k == "mtu" && err == nil && base == "solomon" && n >= 1280 && n <= 1360: // wg.Open's range
			r.mtu = n
		case k == "mtu" && err == nil && base == "wireguard" && n >= 576 && n <= 9000:
			r.mtu = n
		case k == "clamp" && err == nil && n >= 576:
			r.clamp = n
		case k == "cover" && base == "solomon" && err == nil && n >= 0 && n <= 2:
			cover = n
		case k == "carrier" && base == "solomon" && v == "https3":
			carrier = v
		case k == "carrier" && base == "solomon" && v == "tcp":
			return rowSpec{}, fmt.Errorf("row %q: the TCP carrier needs a TCP path; the UDP proxy shapes only UDP (it waits for the bridge)", tok)
		case k == "split" && base == "solomon" && (v == "0" || v == "1"):
			r.split = v == "1"
		case k == "fec" && base == "solomon" && (v == "0" || v == "1"):
			r.fec = v == "1"
		case k == "trm" && base == "solomon" && (v == "0" || v == "1"):
			r.trm = v == "1"
		case k == "cc" && base == "solomon" && (v == "newreno" || v == "bbr3"):
			r.bbr3 = v == "bbr3"
		case k == "upcc" && base == "solomon" && v == "bbr3":
			r.trmBBR3 = true
		case k == "ref" && v == "1":
			r.reference = true
		default:
			return rowSpec{}, fmt.Errorf("row %q: bad parameter %q", tok, kv)
		}
	}
	if r.trmBBR3 && !r.trm {
		return rowSpec{}, fmt.Errorf("row %q: upcc=bbr3 needs trm=1", tok)
	}
	if r.clamp >= r.mtu {
		return rowSpec{}, fmt.Errorf("row %q: clamp=%d must be below the tunnel MTU %d", tok, r.clamp, r.mtu)
	}
	clamp := ""
	if r.clamp > 0 {
		clamp = fmt.Sprintf(", inner TCP MTU %d (MSS clamp)", r.clamp)
	}
	if base == "solomon" {
		level := []string{"关闭", "平衡", "强"}[cover]
		r.mode = fmt.Sprintf("标准, HTTPS/3, cover %s, inner MTU %d", level, r.mtu)
		if r.trm {
			r.mode += ", TCP termination on (trm)"
			if r.trmBBR3 {
				r.mode += ", upload BBRv3 (lab)"
			}
		} else if strings.Contains(params, "trm=0") {
			r.mode += ", TCP termination off"
		}
		if r.fec {
			r.mode += ", loss repair on (relay -fec, client lossrepair)"
		} else if strings.Contains(params, "fec=0") {
			r.mode += ", loss repair off"
		}
		if r.split {
			r.mode += ", split envelopes on (relay -split-envelopes)"
		} else if strings.Contains(params, "split=0") {
			r.mode += ", split envelopes off"
		}
		if r.fec {
			r.mode += ", loss repair on (relay -fec, client LossRepair)"
		} else if strings.Contains(params, "fec=0") {
			r.mode += ", loss repair off"
		}
		if r.bbr3 {
			r.mode += ", outer CC BBRv3 both ways (lab install, gate not passed)"
		}
		r.config = fmt.Sprintf("core/wg.Open: %s carrier, cover level %d %s, default bucket padding, inner MTU %d; "+
			"relay = cuventransport.ServeHTTPSRelay", carrier, cover, level, r.mtu)
		r.clientArgs = []string{"-proto", "solomon", "-carrier", carrier, "-obfuscation", strconv.Itoa(cover)}
		if r.fec {
			r.clientArgs = append(r.clientArgs, "-lossrepair")
		}
		if r.trm {
			r.clientArgs = append(r.clientArgs, "-trm")
			if r.trmBBR3 {
				r.clientArgs = append(r.clientArgs, "-trm-bbr3")
			}
		}
	} else {
		r.mode = fmt.Sprintf("userspace, MTU %d", r.mtu)
		r.config = fmt.Sprintf("wireguard-go device, default settings, MTU %d", r.mtu)
	}
	r.mode += clamp
	r.config += clamp
	return r, nil
}

// oneReference refuses a selection with more than one reference row (a
// parametrised ref=1 beside the plain solomon row, say): the cell compares
// against one row, and a second would print "reference" uncompared.
func oneReference(specs []rowSpec) error {
	var refs []string
	for _, r := range specs {
		if r.reference {
			refs = append(refs, r.key)
		}
	}
	if len(refs) > 1 {
		return fmt.Errorf("-rows selects %d reference rows (%s); keep one (ref=1 on a parametrised row needs the plain solomon row left out)",
			len(refs), strings.Join(refs, ", "))
	}
	return nil
}

// build is what the running binary knows about itself, read once.
type build struct {
	commit string // vcs.revision, short, with "+dirty" when vcs.modified
	dirty  bool
	deps   map[string]string
	sha256 string // of the executable
}

func (b build) dep(path string) string {
	if v := b.deps[path]; v != "" {
		return v
	}
	return "(unknown)"
}

// readBuild reads the binary's build info: the commit from vcs.revision and
// vcs.modified (stamped by `go build`; `go run` stamps none, so it falls back
// to `git describe --always --dirty`), dependency versions, and the
// executable's SHA-256.
func readBuild(self string) (build, error) {
	b := build{deps: map[string]string{}}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			v := d.Version
			if d.Replace != nil {
				v += " => " + d.Replace.Path + " " + d.Replace.Version
			}
			b.deps[d.Path] = v
		}
		for _, kv := range info.Settings {
			switch kv.Key {
			case "vcs.revision":
				b.commit = kv.Value[:min(len(kv.Value), 12)]
			case "vcs.modified":
				b.dirty = kv.Value == "true"
			}
		}
	}
	if b.commit == "" {
		out, err := exec.Command("git", "describe", "--always", "--dirty", "--abbrev=12").Output()
		if err != nil {
			return b, fmt.Errorf("no vcs stamp and no git: %w", err)
		}
		b.commit = strings.TrimSpace(string(out))
		b.dirty = strings.HasSuffix(b.commit, "-dirty")
		b.commit = strings.TrimSuffix(b.commit, "-dirty")
	}
	if b.dirty {
		b.commit += "+dirty"
	}
	f, err := os.Open(self)
	if err != nil {
		return b, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return b, err
	}
	b.sha256 = hex.EncodeToString(h.Sum(nil))
	return b, nil
}

func freePort(network string) (uint16, error) {
	switch network {
	case "udp":
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return 0, err
		}
		defer c.Close()
		return uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
	default:
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return 0, err
		}
		defer l.Close()
		return uint16(l.Addr().(*net.TCPAddr).Port), nil
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cell := fs.String("cell", "bulk", "cell to run (bulk: goodput)")
	direction := fs.String("direction", "down", "down, up or both")
	n := fs.Int("n", fieldlab.MinRuns, "valid runs per row")
	maxRuns := fs.Int("max-runs", 0, "run cap per row (default 2n); a row short of n valid runs at the cap is unstable")
	outDir := fs.String("out", "", "directory for the scorecard (JSON and Markdown)")
	span := fs.Duration("span", 10*time.Second, "measured span per run")
	only := fs.String("rows", "", "comma-separated row keys (solomon, solomon-off, wireguard, wireguard-1280, hysteria-brutal, hysteria-bbr; default all)")
	rate := fs.Float64("rate-mbps", 0, "custom path: rate each way in Mbit/s (replaces the cell's paths)")
	rtt := fs.Duration("rtt", 80*time.Millisecond, "custom path: round-trip delay")
	loss := fs.Float64("loss", 0, "custom path: random loss each way")
	queueBDP := fs.Float64("queue-bdp", 1, "custom path: drop-tail queue in bandwidth-delay products")
	pathFilter := fs.String("paths", "", "comma-separated default path keys (clean, deep-queue, blackhole-1400, fragment-1400, loss-3, loss-1, inject-garbage, inject-replay); default all")
	fragment := fs.Bool("fragment", false, "custom path: deliver packets over the MTU as two IPv4 fragments instead of dropping them")
	mtu := fs.Int("mtu", fieldlab.DefaultMTU, "custom path: path MTU (IPv4 packet bytes; bigger packets are dropped without ICMP)")
	allowDirty := fs.Bool("allow-dirty", false, "allow a binary built from a modified tree (its rows are marked +dirty)")
	diag := fs.Bool("diag", false, "allow CUVEN_FIELDLAB_* diagnostic variables (the scorecard is marked not for publication)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var cellPaths []fieldlab.Path
	for _, p := range paths {
		cellPaths = append(cellPaths, p.path)
	}
	if *pathFilter != "" {
		cellPaths = nil
		for _, key := range strings.Split(*pathFilter, ",") {
			i := slices.IndexFunc(paths, func(p struct {
				key  string
				path fieldlab.Path
			}) bool {
				return p.key == key
			})
			if i < 0 {
				return fmt.Errorf("-paths: no default path %q (keys: clean, deep-queue, blackhole-1400, fragment-1400, loss-3, loss-1, inject-garbage, inject-replay)", key)
			}
			cellPaths = append(cellPaths, paths[i].path)
		}
	}
	if *rate > 0 || *loss > 0 {
		cellPaths = []fieldlab.Path{newPath("custom", *rate, *rtt, *loss, *queueBDP, *mtu)}
		if *fragment {
			cellPaths[0] = fragmenting(cellPaths[0])
		}
	}
	if *cell != "bulk" || *outDir == "" {
		return errors.New("run needs -cell bulk and -out")
	}
	dirs := map[string][]string{"down": {"down"}, "up": {"up"}, "both": {"down", "up"}}[*direction]
	if dirs == nil {
		return fmt.Errorf("unknown -direction %q", *direction)
	}
	if *maxRuns == 0 {
		*maxRuns = 2 * *n
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := readBuild(self)
	if err != nil {
		return err
	}
	if b.dirty && !*allowDirty {
		return fmt.Errorf("binary built from a modified tree (%s); commit first or pass -allow-dirty", b.commit)
	}
	var diagnostics []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CUVEN_FIELDLAB_") && !strings.HasPrefix(kv, "CUVEN_FIELDLAB_CACHE=") {
			diagnostics = append(diagnostics, kv)
		}
	}
	if len(diagnostics) > 0 && !*diag {
		return fmt.Errorf("diagnostic variables set (%s); they perturb runs: unset them or pass -diag", strings.Join(diagnostics, ", "))
	}
	var specs []rowSpec
	if *only == "" {
		specs = rows(b)
	} else {
		for _, tok := range rowTokens(*only) {
			r, err := rowFor(b, tok)
			if err != nil {
				return err
			}
			specs = append(specs, r)
		}
	}
	if err := oneReference(specs); err != nil {
		return err
	}
	if len(specs) == 0 {
		return fmt.Errorf("no row matches -rows %q", *only)
	}
	sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: b.commit, When: time.Now(), Machine: fieldlab.ThisMachine(),
		Method: fmt.Sprintf("Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over %v counted "+
			"from the first read after it, by when the bytes are read, leaving out its first second (seconds 2-10 of a 10 s span; "+
			"a tunnel's warm-up backlog drains into it) (upload: by the server, as it receives them). Rows run "+
			"interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on "+
			"the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is "+
			"rerun and never compared. A run with a gap of %v or more between reads inside the span, or on a clean path a "+
			"goodput below %.0f %% of the path rate, is flagged and kept at its measured value. Rows run until the reference "+
			"row (Solomon, app default) has %d kept pairs with every other row, or %d run indices (then the comparison is "+
			"unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept "+
			"pairs; a lead or a loss needs both to show ≥ %d pairs, a 95 %% interval excluding zero, and ≥ %.0f %% relative "+
			"difference. Mean with a Student-t 95 %% interval, median and IQR. Server and client are separate processes on "+
			"loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte "+
			"path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a "+
			"device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked \"inner RTO (lab stand-in)\" "+
			"and kept (a different inner TCP stack "+
			"from the kernel TCP that proxy rows would use). "+clientOffloads+" Upload results are read out of band (the "+
			"server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).",
			*span, fieldlab.MaxStall, 100*fieldlab.MinShareClean, *n, *maxRuns, fieldlab.MinRuns, 100*fieldlab.DefaultMinEffect)}
	sc.Diagnostics = diagnostics
	for pi, path := range cellPaths {
		clean := path.Up.Loss == 0 && path.Down.Loss == 0 && path.Up.GE == nil && path.Down.GE == nil
		warmup := max(3*time.Second, 20*(path.Up.Delay+path.Down.Delay))
		for _, dir := range dirs {
			pathMbps := float64(path.Down.RateBps) / 1e6
			if dir == "up" {
				pathMbps = float64(path.Up.RateBps) / 1e6
			}
			c := fieldlab.Cell{Name: "bulk " + map[string]string{"down": "download", "up": "upload"}[dir], Metric: "goodput",
				Unit: "Mbit/s", HigherIsBetter: true, Path: path.Name, PathKind: pathKind}
			if !clean {
				c.Note = "inner-TCP-limited"
			}
			for _, r := range specs {
				row := fieldlab.Row{Key: r.key, Protocol: r.protocol, Mode: r.mode, Version: r.version, Config: r.config,
					Note: r.note, Reference: r.reference, NotRun: r.notRun, Harness: b.sha256}
				if r.notRun == "" {
					row.Binary = b.sha256 // the runner's helpers carry these rows' traffic
				}
				c.Rows = append(c.Rows, row)
			}
			fieldlab.RunCell(&c, *n, *maxRuns, func(i int) uint64 { return uint64(pi*1000 + i + 1) }, func(k, i int, seed uint64) fieldlab.Run {
				r := specs[k]
				var run fieldlab.Run
				t, stats, err := runOnce(self, r, path, seed, dir, warmup, *span)
				run.Stats = &stats
				// The bulk data must have crossed the link of the cell's
				// direction: a check on the runner itself.
				along, against := stats.Down.BytesDelivered, stats.Up.BytesDelivered
				if dir == "up" {
					along, against = against, along
				}
				switch {
				case err != nil:
					run.Harness = err.Error()
				case t.Bytes > 0 && (along < uint64(t.Bytes) || along < against):
					run.Harness = fmt.Sprintf("direction check: %d bytes measured; the %s link carried %d, the other %d",
						t.Bytes, dir, along, against)
				default:
					run.Value, run.LongestGap, run.Intervals = t.Mbps, t.LongestGap, t.Intervals
					run.ResultSource = t.Source
					run.Flag = fieldlab.Flag(t, pathMbps, clean)
				}
				fmt.Fprintf(os.Stderr, "%s [%s] / %s / %s / run %d: %.2f Mbit/s %s%s\n", r.protocol, r.key, path.Name, dir, i,
					run.Value, run.Harness, run.Flag)
				return run
			})
			for _, r := range c.Rows {
				if r.Failed() > 1 {
					c.Note = strings.TrimPrefix(c.Note+"; ", "; ") +
						fmt.Sprintf("not for publication: %s %s had %d harness failures", r.Protocol, r.Mode, r.Failed())
				}
			}
			sc.Cells = append(sc.Cells, c)
		}
	}
	sc.Machine.EndLoad()
	if err := sc.WriteJSON(filepath.Join(*outDir, "scorecard.json")); err != nil {
		return err
	}
	md := sc.Markdown()
	fmt.Print(md)
	return os.WriteFile(filepath.Join(*outDir, "scorecard.md"), []byte(md), 0o644)
}

// runOnce runs one row once on one path in one direction.
func runOnce(self string, r rowSpec, path fieldlab.Path, seed uint64, direction string, warmup, span time.Duration) (_ fieldlab.Transfer, stats fieldlab.RunStats, _ error) {
	var none fieldlab.Transfer
	dir, err := os.MkdirTemp("", "fieldlab-run-")
	if err != nil {
		return none, stats, err
	}
	defer os.RemoveAll(dir)
	s, err := fieldlab.NewWGSetup()
	if err != nil {
		return none, stats, err
	}
	if s.WGPort, err = freePort("udp"); err != nil {
		return none, stats, err
	}
	if s.RelayPort, err = freePort("udp"); err != nil {
		return none, stats, err
	}
	if s.RelayTCPPort, err = freePort("tcp"); err != nil {
		return none, stats, err
	}
	target := s.WGPort
	if r.relay {
		target = s.RelayPort
	}
	proxy, err := fieldlab.NewUDPProxy(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), target), path, seed)
	if err != nil {
		return none, stats, err
	}
	defer proxy.Close()
	defer func() {
		stats.Up, stats.Down = proxy.Stats()
		stats.MaxLateness = proxy.MaxLateness()
		stats.UpMTU, stats.DownMTU = proxy.MTUStats()
		stats.Injected = proxy.Injected()
		// The helpers have exited (the server's stop runs first), so their
		// counter files are complete.
		var carrier netpath.Counters
		if fieldlab.ReadJSON(dir, fieldlab.ClientCarrierFile, &carrier) {
			stats.ClientCarrier = &carrier
		}
		var ucc fieldlab.ClientUplinkCC
		if fieldlab.ReadJSON(dir, fieldlab.ClientUplinkCCFile, &ucc) {
			stats.ClientUplinkCC = &ucc
		}
		var relay map[string]uint64
		if fieldlab.ReadJSON(dir, fieldlab.RelayCountersFile, &relay) {
			stats.RelayCounters = relay
		}
		if !r.trm { // under TCP-TERM the server's inner stack carries none of the flow
			stats.ServerTCP = fieldlab.ReadTCPStats(dir, fieldlab.ServerTCPFile)
		}
		stats.ClientTCP = fieldlab.ReadTCPStats(dir, fieldlab.ClientTCPFile)
		sender, link, mtu := stats.ServerTCP, stats.Down, stats.DownMTU
		if direction == "up" {
			sender, link, mtu = stats.ClientTCP, stats.Up, stats.UpMTU
		}
		if sender != nil {
			stats.SenderRTOs = sender.Timeouts
			stats.SenderRetransmits = sender.Retransmits
		}
		stats.SenderPathDrops = link.Blackout + link.Blocked + link.Loss + link.Policer + link.Queue + mtu.Oversize
	}()
	s.Endpoint = proxy.Addr().String()
	s.InnerMTU = r.mtu
	s.SplitEnvelopes = r.split
	s.FEC = r.fec
	if r.trm {
		host, err := hostIPv4()
		if err != nil {
			return none, stats, err
		}
		l, err := net.Listen("tcp4", net.JoinHostPort(host.String(), "0"))
		if err != nil {
			return none, stats, err
		}
		s.HostBulk = l.Addr().String()
		l.Close()
		s.TCPTermination = true
	}
	s.BBR3 = r.bbr3
	s.ResultDir = dir
	s.ClampMTU = r.clamp
	setup := filepath.Join(dir, "setup.json")
	if err := s.Save(setup); err != nil {
		return none, stats, err
	}
	serverArgs := []string{"serve", "-setup", setup}
	if r.relay {
		serverArgs = append(serverArgs, "-relay")
	}
	server := exec.Command(self, serverArgs...)
	stdout, err := server.StdoutPipe()
	if err != nil {
		return none, stats, err
	}
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		return none, stats, err
	}
	defer func() {
		_ = server.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = server.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = server.Process.Kill()
			<-done
		}
		if ps := server.ProcessState; ps != nil {
			stats.ServerCPU = ps.UserTime() + ps.SystemTime()
		}
	}()
	ready := make(chan bool, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(line) == "ready"
	}()
	select {
	case ok := <-ready:
		if !ok {
			return none, stats, errors.New("server helper did not become ready")
		}
	case <-time.After(20 * time.Second):
		return none, stats, errors.New("server helper timed out")
	}
	clientArgs := append([]string{"client", "-setup", setup, "-span", span.String(), "-warmup", warmup.String(),
		"-direction", direction}, r.clientArgs...)
	cmd := exec.Command(self, clientArgs...)
	cmd.Env = append(os.Environ(), noGSOEnv+"=true") // every client: no quic-go GSO, as on iOS
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if os.Getenv("CUVEN_FIELDLAB_RTTPROBE") != "" {
		cmd.Stderr = io.MultiWriter(&stderr, os.Stderr)
	}
	out, err := cmd.Output()
	if ps := cmd.ProcessState; ps != nil {
		stats.ClientCPU = ps.UserTime() + ps.SystemTime()
	}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return none, stats, err
		}
		// A crash on any goroutine, or an exit after the tunnel started, is
		// the row's: a flagged run at 0. Before that, the harness's.
		if flag := fieldlab.ClientExitFlag(stderr.Bytes()); flag != "" {
			return fieldlab.Transfer{Failure: flag}, stats, nil
		}
		return none, stats, fmt.Errorf("client: %s", strings.TrimSpace(stderr.String()))
	}
	if up, down := proxy.Stats(); os.Getenv("CUVEN_FIELDLAB_PATHSTATS") != "" {
		fmt.Fprintf(os.Stderr, "path stats %s: up %+v down %+v\n", r.protocol, up, down)
	}
	var t fieldlab.Transfer
	if err := json.Unmarshal(out, &t); err != nil {
		return none, stats, fmt.Errorf("client output %q: %w", out, err)
	}
	return uploadFallback(t, dir), stats, nil
}
