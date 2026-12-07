//go:build fieldlab && advlab && linux

// Package udprows runs the UDP rivals (Hysteria 2, TUIC) on fieldlab's own runner, the loopback UDP proxy
// (fieldlab.NewUDPProxy) with shape's gate paths and seeds, so their rows sit beside shape's Solomon rows: the
// rival's client and server on 127.0.0.1, the proxy between them, the bulk stream (fieldlab.ServeBulk) dialled
// through the client's SOCKS5 port and measured by fieldlab.Download / Upload (seconds 2–10 of the span).
package udprows

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// gatePath is shape's newPath (cmd/cuven-fieldlab): 20 Mbit/s and 40 ms each way, Bernoulli loss each way, a
// drop-tail queue of one BDP (200 000 B), path MTU 1500. index is the path's place in shape's list, for the seeds.
type gatePath struct {
	key   string
	index int
	path  fieldlab.Path
}

func newGatePath(key string, index int, name string, loss float64) gatePath {
	const rate, rtt = 20e6, 80 * time.Millisecond
	c := emulate.Config{RateBps: int64(rate), Delay: rtt / 2, Loss: loss, QueueBytes: max(int(rate/8*rtt.Seconds()), 64<<10)}
	return gatePath{key, index, fieldlab.Path{Name: fmt.Sprintf("%s: 20 Mbit/s, 80ms RTT, %.1f %% loss each way, drop-tail queue = 1 BDP, path MTU %d",
		name, 100*loss, fieldlab.DefaultMTU), Up: c, Down: c, MTU: fieldlab.DefaultMTU}}
}

// gatePaths are shape's loss-3 (index 4) and loss-1 (index 5).
var gatePaths = []gatePath{newGatePath("loss-3", 4, "3 % loss", 0.03), newGatePath("loss-1", 5, "1 % loss", 0.01)}

func freePort(network string) (int, error) {
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port, nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func listening(network string, port int) bool {
	flag := map[string]string{"udp": "-Hlnu", "tcp": "-Hlnt"}[network]
	out, _ := exec.Command("ss", flag, "sport = :"+strconv.Itoa(port)).Output()
	return len(strings.TrimSpace(string(out))) > 0
}

// start runs one side's daemon on the host, with a clean environment plus extra.
func start(bin, dir, label string, c configs.Command, extra ...string) (*exec.Cmd, error) {
	p, err := configs.Resolve(bin, c.Binary)
	if err != nil {
		return nil, err
	}
	log, err := os.Create(filepath.Join(dir, label+".log"))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(p, c.Args...)
	cmd.Env = append(append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, c.Env...), extra...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	go func() { cmd.Wait(); log.Close() }()
	return cmd, nil
}

func stop(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		cmd.Process.Kill()
	}
}

// socks5 opens a TCP connection to target through the SOCKS5 proxy at proxy (no authentication).
func socks5(proxy string, target netip.AddrPort) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	req := []byte{5, 1, 0}
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks5 greeting: %v %v", rep, err)
	}
	a := target.Addr().As4()
	conn := append([]byte{5, 1, 0, 1}, a[:]...)
	conn = binary.BigEndian.AppendUint16(conn, target.Port())
	if _, err := c.Write(conn); err != nil {
		c.Close()
		return nil, err
	}
	var hdr [10]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks5 connect: %v %v", hdr, err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// errHarness marks a failure outside the protocol (setup, a helper that did not start).
type errHarness struct{ error }

// runOnce runs protocol p once over path with seed: the server on loopback, the proxy in front of it, the client
// dialling the proxy, then the bulk transfer through the client's SOCKS5 port.
func runOnce(p configs.Protocol, bin string, path fieldlab.Path, seed uint64, up bool, warmup, span time.Duration) (fieldlab.Transfer, error) {
	dir, err := os.MkdirTemp("", "udprows-")
	if err != nil {
		return fieldlab.Transfer{}, errHarness{err}
	}
	defer os.RemoveAll(dir)
	bulk, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fieldlab.Transfer{}, errHarness{err}
	}
	defer bulk.Close()
	go fieldlab.ServeBulk(bulk)
	lab := configs.DefaultLab(dir)
	lab.ServerIP, lab.ClientIP = "127.0.0.1", "127.0.0.1"
	lab.UpMbps, lab.DownMbps = 20, 20 // Brutal states the path's rate
	for _, f := range []struct {
		dst *int
		net string
	}{{&lab.ServerPort, "udp"}, {&lab.SOCKSPort, "tcp"}, {&lab.SitePort, "tcp"}} {
		if *f.dst, err = freePort(f.net); err != nil {
			return fieldlab.Transfer{}, errHarness{err}
		}
	}
	proxy, err := fieldlab.NewUDPProxy(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(lab.ServerPort)), path, seed)
	if err != nil {
		return fieldlab.Transfer{}, errHarness{err}
	}
	defer proxy.Close()
	lab.DialPort = int(proxy.Addr().Port())
	setup, err := configs.Render(p, lab)
	if err != nil {
		return fieldlab.Transfer{}, errHarness{err}
	}
	server, err := start(bin, dir, "server", setup.Server.Daemon)
	if err != nil {
		return fieldlab.Transfer{}, errHarness{err}
	}
	defer stop(server)
	for i := 0; !listening("udp", lab.ServerPort); i++ {
		if i == 100 {
			out, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			return fieldlab.Transfer{}, errHarness{fmt.Errorf("server not ready: %s", out)}
		}
		time.Sleep(50 * time.Millisecond)
	}
	// No client-side GSO, as on iOS (the QUIC clients read it).
	client, err := start(bin, dir, "client", setup.Client.Daemon, "QUIC_GO_DISABLE_GSO=true")
	if err != nil {
		return fieldlab.Transfer{}, errHarness{err}
	}
	defer stop(client)
	for i := 0; !listening("tcp", lab.SOCKSPort); i++ {
		if i == 100 {
			out, _ := os.ReadFile(filepath.Join(dir, "client.log"))
			return fieldlab.Transfer{}, errHarness{fmt.Errorf("client not ready: %s", out)}
		}
		time.Sleep(50 * time.Millisecond)
	}
	// A tunnel that does not connect or carry data across the path is the protocol's failure (a flagged 0).
	c, err := socks5(fmt.Sprintf("127.0.0.1:%d", lab.SOCKSPort), bulk.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		return fieldlab.Transfer{Failure: "connect: " + err.Error()}, nil
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), warmup+span+time.Minute)
	defer cancel()
	go func() { <-ctx.Done(); c.Close() }()
	if up {
		return fieldlab.Upload(c, warmup, span)
	}
	return fieldlab.Download(c, warmup, span)
}

// TestUDPRivals runs FIELDLAB_RIVALS (default hysteria2-bbr,tuic-v5) on shape's loss-1 and loss-3 gate paths, both
// directions, n = CUVEN_FIELDLAB_RUNS (default 10), warm-up 3 s and span 10 s (shape's), and writes one Scorecard
// to CUVEN_FIELDLAB_OUT. FIELDLAB_PATHS picks path keys (comma-separated).
func TestUDPRivals(t *testing.T) {
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" {
		t.Skip("set CUVEN_FIELDLAB=1 and FIELDLAB_BIN")
	}
	n := 10
	if v, err := strconv.Atoi(os.Getenv("CUVEN_FIELDLAB_RUNS")); err == nil && v > 0 {
		n = v
	}
	rivals := strings.Split(os.Getenv("FIELDLAB_RIVALS"), ",")
	if rivals[0] == "" {
		rivals = []string{string(configs.Hysteria2BBR), string(configs.TUIC)}
	}
	const warmup, span = 3 * time.Second, 10 * time.Second
	commit, _ := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: strings.TrimSpace(string(commit)), When: time.Now(), Machine: fieldlab.ThisMachine(),
		Method: "tlab's UDP rivals on fieldlab's runner (configs/udprows): shape's gate paths and seeds (path index × 1000 + run index + 1), " +
			"the rival's client and server on loopback with fieldlab.UDPProxy between them, the bulk stream through the client's SOCKS5 " +
			"port; goodput over seconds 2–10 of a 10 s span after a 3 s warm-up. The proxied TCP legs are the host's loopback " +
			"kernel TCP at each end (the rival terminates TCP; only its QUIC crosses the lossy path). Client QUIC_GO_DISABLE_GSO=true."}
	if only := os.Getenv("FIELDLAB_PATHS"); only != "" {
		sc.Diagnostics = append(sc.Diagnostics, "FIELDLAB_PATHS="+only)
	}
	for _, gp := range gatePaths {
		if only := os.Getenv("FIELDLAB_PATHS"); only != "" && !strings.Contains(","+only+",", ","+gp.key+",") {
			continue
		}
		for _, up := range []bool{false, true} {
			dir := map[bool]string{false: "down", true: "up"}[up]
			c := fieldlab.Cell{Name: fmt.Sprintf("bulk %s, %s", dir, gp.key), Metric: "goodput", Unit: "Mbit/s", HigherIsBetter: true,
				Path: gp.path.Name, PathKind: "loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end"}
			for _, r := range rivals {
				c.Rows = append(c.Rows, fieldlab.Row{Key: r, Protocol: r, Mode: "client QUIC GSO off", Config: string(r) + ": configured as its documentation recommends (core/internal/fieldlab/configs; Brutal states the 20 Mbit/s path rate)"})
			}
			pi := gp.index
			fieldlab.RunCell(&c, n, 3*n, func(i int) uint64 { return uint64(pi*1000 + i + 1) }, func(k, i int, seed uint64) fieldlab.Run {
				run := fieldlab.Run{Index: i, Seed: seed}
				tr, err := runOnce(configs.Protocol(rivals[k]), bin, gp.path, seed, up, warmup, span)
				if h, ok := err.(errHarness); ok {
					run.Harness = h.Error()
					return run
				}
				if err != nil && tr.Failure == "" {
					tr.Failure = err.Error()
				}
				run.Value = tr.Mbps
				run.Flag = fieldlab.Flag(tr, 20, false)
				t.Logf("%s %s run %d: %.2f Mbit/s %s", c.Name, rivals[k], i, tr.Mbps, run.Flag)
				return run
			})
			sc.Cells = append(sc.Cells, c)
		}
	}
	sc.Machine.EndLoad()
	md := sc.Markdown()
	t.Log("\n" + md)
	if out := os.Getenv("CUVEN_FIELDLAB_OUT"); out != "" {
		os.MkdirAll(out, 0o755)
		os.WriteFile(filepath.Join(out, "udp-rivals.md"), []byte(md), 0o644)
		if err := sc.WriteJSON(filepath.Join(out, "udp-rivals.json")); err != nil {
			t.Fatal(err)
		}
	}
}
