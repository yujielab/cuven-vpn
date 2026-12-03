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
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cuven-fieldlab run|fetch|serve|client ...")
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
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-fieldlab:", err)
		os.Exit(1)
	}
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
func client(args []string) error {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	setupPath := fs.String("setup", "", "setup file")
	proto := fs.String("proto", "", "solomon or wireguard")
	carrier := fs.String("carrier", "https3", "Solomon's carrier: https3 or tcp")
	level := fs.Int("obfuscation", 0, "Solomon's cover level: 0 关闭, 1 平衡, 2 强")
	warmup := fs.Duration("warmup", 3*time.Second, "unmeasured start")
	span := fs.Duration("span", 10*time.Second, "measured span")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := fieldlab.LoadWGSetup(*setupPath)
	if err != nil {
		return err
	}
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
		st, closeFn, err = fieldlab.SolomonClient(ctx, s, fieldlab.SolomonOptions{Carriers: []wg.Carrier{c}, Obfuscation: *level})
	default:
		err = fmt.Errorf("unknown protocol %q", *proto)
	}
	if err != nil {
		return err
	}
	defer closeFn()
	var conn net.Conn
	for attempt := 0; ; attempt++ {
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err = st.Dial(dctx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
		dcancel()
		if err == nil || attempt == 5 {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("dial through the tunnel: %w", err)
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
	t, err := fieldlab.Download(conn, *warmup, *span)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(t)
}

// paths are the first deliverable's paths (DESIGN18 §2.1): 20 Mbit/s each
// way with 40 ms each way (80 ms RTT), clean and with 3 % random loss each
// way. The queue is one bandwidth-delay product (emulate's default).
var paths = []fieldlab.Path{
	{Name: "clean 20 Mbit/s, 80 ms RTT", Up: emulate.Config{RateBps: 20e6, Delay: 40 * time.Millisecond},
		Down: emulate.Config{RateBps: 20e6, Delay: 40 * time.Millisecond}},
	{Name: "3 % loss each way, 20 Mbit/s, 80 ms RTT", Up: emulate.Config{RateBps: 20e6, Delay: 40 * time.Millisecond, Loss: 0.03},
		Down: emulate.Config{RateBps: 20e6, Delay: 40 * time.Millisecond, Loss: 0.03}},
}

type rowSpec struct {
	protocol, mode, version, config string
	clientArgs                      []string
	relay                           bool
	notRun                          string
}

func rows() []rowSpec {
	hy := "this session's permission check refuses executing downloaded third-party binaries; " +
		"needs the owner's permission (pinned and verified: hysteria 2.7.0)"
	return []rowSpec{
		{protocol: "Solomon", mode: "标准, HTTPS/3", version: commit(), relay: true,
			config:     "core/wg.Open with the app's defaults: HTTPS/3 carrier, 关闭 cover, default bucket padding; relay = cuventransport.ServeHTTPSRelay",
			clientArgs: []string{"-proto", "solomon", "-carrier", "https3"}},
		{protocol: "WireGuard", mode: "userspace, no obfuscation", version: "wireguard-go " + vendoredWireGuard(),
			config:     "wireguard-go device, default settings, inner MTU 1280 as Solomon's",
			clientArgs: []string{"-proto", "wireguard"}},
		{protocol: "Hysteria 2", mode: "Brutal (bandwidth 20 Mbit/s up/down)", version: "2.7.0", notRun: hy,
			config: "docs (v2.hysteria.network, Full Client Config): `bandwidth: {up: 20 mbps, down: 20 mbps}` selects Brutal"},
		{protocol: "Hysteria 2", mode: "BBR (no bandwidth)", version: "2.7.0", notRun: hy,
			config: "docs: omitting `bandwidth` on the client uses BBR"},
	}
}

// commit is read once per process, so a commit made during a run cannot
// relabel its later rows.
var commit = sync.OnceValue(func() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	if dirty, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(dirty) > 0 {
		return strings.TrimSpace(string(out)) + "+dirty"
	}
	return strings.TrimSpace(string(out))
})

func vendoredWireGuard() string {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		return "(vendored)"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "golang.zx2c4.com/wireguard" {
			return f[1]
		}
	}
	return "(vendored)"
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
	cell := fs.String("cell", "bulk", "cell to run (bulk: download goodput)")
	n := fs.Int("n", fieldlab.MinRuns, "runs per row")
	outDir := fs.String("out", "", "directory for the scorecard (JSON and Markdown)")
	span := fs.Duration("span", 10*time.Second, "measured span per run")
	only := fs.String("rows", "", "comma-separated protocols to run (default all)")
	rate := fs.Float64("rate-mbps", 0, "custom path: rate each way in Mbit/s (replaces the cell's paths)")
	rtt := fs.Duration("rtt", 80*time.Millisecond, "custom path: round-trip delay")
	loss := fs.Float64("loss", 0, "custom path: random loss each way")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cellPaths := paths
	if *rate > 0 || *loss > 0 {
		c := emulate.Config{RateBps: int64(*rate * 1e6), Delay: *rtt / 2, Loss: *loss}
		cellPaths = []fieldlab.Path{{Name: fmt.Sprintf("custom: %.0f Mbit/s each way, %v RTT, %.1f %% loss each way", *rate, *rtt, 100**loss), Up: c, Down: c}}
	}
	if *cell != "bulk" || *outDir == "" {
		return errors.New("run needs -cell bulk and -out")
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: commit(), When: time.Now(), Machine: fieldlab.ThisMachine(),
		Method: fmt.Sprintf("Bulk download through the tunnel: 3 s warm-up, then goodput over %v, n = %d per row, mean with "+
			"a Student-t 95 %% interval; a lead needs non-overlapping intervals. Server and client are separate processes on "+
			"loopback; fieldlab's userspace proxy (advlab/emulate links) imposes the path. WireGuard-based rows carry inner "+
			"TCP on gVisor (CUBIC, SACK) at both ends; proxy rows carry it on the host kernel.", *span, *n)}
	for pi, path := range cellPaths {
		c := fieldlab.Cell{Name: "bulk download", Metric: "goodput", Unit: "Mbit/s", HigherIsBetter: true, Path: path.Name}
		for _, r := range rows() {
			if *only != "" && !slices.Contains(strings.Split(*only, ","), r.protocol) {
				continue
			}
			row := fieldlab.Row{Protocol: r.protocol, Mode: r.mode, Version: r.version, Config: r.config, NotRun: r.notRun}
			if r.notRun == "" {
				var values []float64
				for i := range *n {
					v, err := runOnce(self, r, path, uint64(pi*1000+i+1), *span)
					if err != nil {
						row.Errors = append(row.Errors, err.Error())
						fmt.Fprintf(os.Stderr, "%s %s run %d: %v\n", r.protocol, path.Name, i, err)
						continue
					}
					fmt.Fprintf(os.Stderr, "%s / %s / run %d: %.2f Mbit/s\n", r.protocol, path.Name, i, v)
					values = append(values, v)
				}
				row.Summary = fieldlab.Summarize(values)
			}
			c.Rows = append(c.Rows, row)
		}
		sc.Cells = append(sc.Cells, c)
	}
	if err := sc.WriteJSON(filepath.Join(*outDir, "scorecard.json")); err != nil {
		return err
	}
	md := sc.Markdown()
	fmt.Print(md)
	return os.WriteFile(filepath.Join(*outDir, "scorecard.md"), []byte(md), 0o644)
}

// runOnce runs one row once on one path and returns its goodput.
func runOnce(self string, r rowSpec, path fieldlab.Path, seed uint64, span time.Duration) (float64, error) {
	dir, err := os.MkdirTemp("", "fieldlab-run-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	s, err := fieldlab.NewWGSetup()
	if err != nil {
		return 0, err
	}
	if s.WGPort, err = freePort("udp"); err != nil {
		return 0, err
	}
	if s.RelayPort, err = freePort("udp"); err != nil {
		return 0, err
	}
	if s.RelayTCPPort, err = freePort("tcp"); err != nil {
		return 0, err
	}
	target := s.WGPort
	if r.relay {
		target = s.RelayPort
	}
	proxy, err := fieldlab.NewUDPProxy(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), target), path, seed)
	if err != nil {
		return 0, err
	}
	defer proxy.Close()
	s.Endpoint = proxy.Addr().String()
	setup := filepath.Join(dir, "setup.json")
	if err := s.Save(setup); err != nil {
		return 0, err
	}
	serverArgs := []string{"serve", "-setup", setup}
	if r.relay {
		serverArgs = append(serverArgs, "-relay")
	}
	server := exec.Command(self, serverArgs...)
	stdout, err := server.StdoutPipe()
	if err != nil {
		return 0, err
	}
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		return 0, err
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
	}()
	ready := make(chan bool, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(line) == "ready"
	}()
	select {
	case ok := <-ready:
		if !ok {
			return 0, errors.New("server helper did not become ready")
		}
	case <-time.After(20 * time.Second):
		return 0, errors.New("server helper timed out")
	}
	clientArgs := append([]string{"client", "-setup", setup, "-span", span.String()}, r.clientArgs...)
	cmd := exec.Command(self, clientArgs...)
	if os.Getenv("CUVEN_FIELDLAB_RTTPROBE") != "" {
		cmd.Stderr = os.Stderr
	}
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return 0, fmt.Errorf("client: %s", strings.TrimSpace(string(ee.Stderr)))
		}
		return 0, err
	}
	if up, down := proxy.Stats(); os.Getenv("CUVEN_FIELDLAB_PATHSTATS") != "" {
		fmt.Fprintf(os.Stderr, "path stats %s: up %+v down %+v\n", r.protocol, up, down)
	}
	var t fieldlab.Transfer
	if err := json.Unmarshal(out, &t); err != nil {
		return 0, fmt.Errorf("client output %q: %w", out, err)
	}
	return t.Mbps, nil
}
