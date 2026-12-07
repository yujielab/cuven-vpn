//go:build fieldlab && advlab && linux

package cost

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

const (
	echoPort = 9999
	tcpPort  = 7001
)

// TestLogs sends one TCP flow and one UDP flow through each server at its default log settings and keeps the logs.
func TestLogs(t *testing.T) {
	binDir := bin(t)
	type result struct {
		Row, TCPTarget, UDPTarget string
		UDPSent, UDPGot           int
		ServerLog, ClientLog      string
	}
	var results []result
	for _, name := range []string{"rome-bbr", "hysteria2-bbr"} {
		b, _ := newBridge(t, clean20, 1)
		func() {
			defer b.Close()
			stopOrigin, err := speed.StartOrigin(b, "cubic")
			if err != nil {
				t.Fatal(err)
			}
			defer stopOrigin()
			stopEcho, err := startListen(b, b.ServerNS, spec{UDP: echoPort})
			if err != nil {
				t.Fatal(err)
			}
			defer stopEcho()
			dir := filepath.Join(outDir(t), "logs-"+name)
			os.RemoveAll(dir)
			udpTarget := fmt.Sprintf("%s:%d", speed.ServerAddr, echoPort)
			r, err := startRow(b, rowNamed(binDir, name), dir, "-udp", "127.0.0.1:5300="+udpTarget)
			if err != nil {
				t.Fatal(err)
			}
			if err := speed.CheckVia(b, r.Session); err != nil { // the TCP flow: one request to the origin
				t.Error(name, err)
			}
			s := spec{Via: "direct", Local: "127.0.0.1:5300", Target: udpTarget, Size: 100, Count: 5, Gap: 200, Wait: 1000}
			if strings.HasPrefix(name, "hysteria") {
				s.Via, s.Proxy = "socks", r.Proxy
			}
			o, err := role(b, b.ClientNS, "udp", s)
			if err != nil {
				t.Error(name, err)
			}
			time.Sleep(time.Second)
			r.Stop()
			res := result{Row: name, TCPTarget: fmt.Sprintf("%s:%d", speed.ServerAddr, speed.OriginBase), UDPTarget: udpTarget,
				UDPSent: o.Sent, UDPGot: o.Got, ServerLog: readFile(r.ServerLog), ClientLog: readFile(r.ClientLog)}
			results = append(results, res)
			t.Logf("%s: UDP %d/%d echoed (%s)\n--- server log ---\n%s", name, o.Got, o.Sent, o.Err, res.ServerLog)
		}()
	}
	writeJSON(t, "logs.json", results)
}

// TestEgress asks each proxy for destinations inside the server: its loopback, its own address, a private address
// on a second interface, and the cloud metadata address.
func TestEgress(t *testing.T) {
	binDir := bin(t)
	type target struct{ Name, Addr string }
	targets := []target{
		{"server loopback", fmt.Sprintf("127.0.0.1:%d", tcpPort)},
		{"localhost (name, resolved by the server)", fmt.Sprintf("localhost:%d", tcpPort)},
		{"the server's own address", fmt.Sprintf("%s:%d", speed.ServerAddr, tcpPort)},
		{"private address on a second interface", fmt.Sprintf("192.168.77.1:%d", tcpPort)},
		{"169.254.169.254 (metadata address)", "169.254.169.254:80"},
	}
	udpTargets := []target{
		{"UDP: server loopback", fmt.Sprintf("127.0.0.1:%d", echoPort)},
		{"UDP: private address on a second interface", fmt.Sprintf("192.168.77.1:%d", echoPort)},
		{"UDP: 169.254.169.254", fmt.Sprintf("169.254.169.254:%d", echoPort)},
	}
	type probeResult struct {
		Target, Addr string
		Reached      bool
		SOCKSReply   int
		Data, Err    string
		// Event is the Rome lab client's event for the flow (the status and Proxy-Status the relay answered).
		Event string `json:",omitempty"`
	}
	type result struct {
		Row       string
		Probes    []probeResult
		Events    string `json:",omitempty"`
		ServerLog string
	}
	var results []result
	for _, name := range []string{"rome-bbr-egress-policy", "rome-bbr", "hysteria2-bbr"} {
		b, _ := newBridge(t, clean20, 2)
		func() {
			defer b.Close()
			// A second and a third interface in the server namespace (TUN devices: the lab kernel has no dummy type).
			for _, args := range [][]string{
				{"tuntap", "add", "dev", "prv0", "mode", "tun"}, {"link", "set", "prv0", "up"}, {"addr", "add", "192.168.77.1/24", "dev", "prv0"},
				{"tuntap", "add", "dev", "md0", "mode", "tun"}, {"link", "set", "md0", "up"}, {"addr", "add", "169.254.169.254/32", "dev", "md0"},
			} {
				if out, err := b.Command(b.ServerNS, "ip", args...).CombinedOutput(); err != nil {
					t.Fatalf("ip %v: %v: %s", args, err, out)
				}
			}
			stop, err := startListen(b, b.ServerNS, spec{TCP: []int{tcpPort, 80}, UDP: echoPort})
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			dir := filepath.Join(outDir(t), "egress-"+name)
			os.RemoveAll(dir)
			var more []string
			for i, u := range udpTargets {
				more = append(more, "-udp", fmt.Sprintf("127.0.0.1:%d=%s", 5300+i, u.Addr))
			}
			r, err := startRow(b, rowNamed(binDir, name), dir, more...)
			if err != nil {
				t.Fatal(err)
			}
			res := result{Row: name}
			rome := strings.HasPrefix(name, "rome")
			lastEvents := 0
			newEvents := func() string {
				lines := strings.Split(strings.TrimSpace(readFile(r.Events)), "\n")
				var keep []string
				for _, l := range lines[min(lastEvents, len(lines)):] {
					if strings.Contains(l, "flow_failed") || strings.Contains(l, "udp_status") || strings.Contains(l, "flow_open_failed") {
						keep = append(keep, l)
					}
				}
				lastEvents = len(lines)
				return strings.Join(keep, " ")
			}
			for _, tg := range targets {
				o, err := role(b, b.ClientNS, "probe", spec{Proxy: r.Proxy, Target: tg.Addr})
				if err != nil {
					t.Fatal(err)
				}
				p := probeResult{Target: tg.Name, Addr: tg.Addr, Reached: strings.HasPrefix(o.Data, "reached"), SOCKSReply: o.Rep, Data: o.Data, Err: o.Err}
				if rome {
					time.Sleep(300 * time.Millisecond)
					p.Event = newEvents()
				}
				res.Probes = append(res.Probes, p)
				t.Logf("%s → %s (%s): reached=%v reply=%d data=%q err=%q event=%s", name, tg.Name, tg.Addr, p.Reached, p.SOCKSReply, p.Data, p.Err, p.Event)
			}
			for i, tg := range udpTargets {
				s := spec{Via: "direct", Local: fmt.Sprintf("127.0.0.1:%d", 5300+i), Target: tg.Addr, Size: 64, Count: 3, Gap: 200, Wait: 1500}
				if !rome {
					s.Via, s.Proxy = "socks", r.Proxy
				}
				o, err := role(b, b.ClientNS, "udp", s)
				if err != nil {
					t.Fatal(err)
				}
				p := probeResult{Target: tg.Name, Addr: tg.Addr, Reached: o.Got > 0, Data: fmt.Sprintf("%d of %d datagrams echoed", o.Got, o.Sent), Err: o.Err}
				if rome {
					p.Event = newEvents()
				}
				res.Probes = append(res.Probes, p)
				t.Logf("%s → %s (%s): reached=%v %s err=%q event=%s", name, tg.Name, tg.Addr, p.Reached, p.Data, p.Err, p.Event)
			}
			r.Stop()
			res.Events, res.ServerLog = readFile(r.Events), readFile(r.ServerLog)
			results = append(results, res)
		}()
	}
	writeJSON(t, "egress.json", results)
	var md strings.Builder
	md.WriteString("| Destination |")
	for _, r := range results {
		md.WriteString(" " + r.Row + " |")
	}
	md.WriteString("\n|---|" + strings.Repeat("---|", len(results)) + "\n")
	for i := range results[0].Probes {
		fmt.Fprintf(&md, "| %s `%s` |", results[0].Probes[i].Target, results[0].Probes[i].Addr)
		for _, r := range results {
			p := r.Probes[i]
			cell := "refused"
			if p.Reached {
				cell = "**reached**"
			}
			if p.Event != "" {
				cell += ": `" + strings.ReplaceAll(p.Event, "|", "/") + "`"
			} else if !p.Reached {
				cell += fmt.Sprintf(" (SOCKS5 reply %d; %s %s)", p.SOCKSReply, p.Data, p.Err)
			}
			md.WriteString(" " + cell + " |")
		}
		md.WriteString("\n")
	}
	_ = os.WriteFile(filepath.Join(outDir(t), "egress.md"), []byte(md.String()), 0o644)
	t.Log("\n" + md.String())
}

// Download is one fixed-size download with its CPU, memory and wire counts.
type Download struct {
	Row                                string
	Run                                int
	Bytes                              int64
	Seconds, Mbit                      float64
	ServerCPU, ClientCPU               float64 // seconds over the download
	ServerCPUPerGB, ClientCPUPerGB     float64
	ServerPeakRSSMiB, ClientPeakRSSMiB float64
	Wire                               Count
	DownOverhead, TotalOverhead        float64 // wire bytes down, and both ways, over payload bytes
	Void, Err                          string
	LagP99Micros                       int64
}

// download runs one fixed-size download through p on a fresh bridge.
func download(t *testing.T, binDir, name string, p speed.Path, n int64, run int, dir string) Download {
	d := Download{Row: name, Run: run}
	b, w := newBridge(t, p, uint64(5000+run))
	defer b.Close()
	stopOrigin, err := speed.StartOrigin(b, "cubic")
	if err != nil {
		d.Err = err.Error()
		return d
	}
	defer stopOrigin()
	r, err := startRow(b, rowNamed(binDir, name), dir)
	if err != nil {
		d.Err = err.Error()
		return d
	}
	defer r.Stop()
	if err := speed.CheckVia(b, r.Session); err != nil {
		d.Err = err.Error()
		return d
	}
	time.Sleep(500 * time.Millisecond)
	sc0, _ := cpuSeconds(r.Server)
	cc0, _ := cpuSeconds(r.Client)
	w0, h0 := w.snap(), b.Health()
	o, err := role(b, b.ClientNS, "get", spec{Proxy: r.Proxy, Target: fmt.Sprintf("%s:%d", r.Target, speed.OriginBulk), N: n})
	w1, h1 := w.snap(), b.Health()
	sc1, err1 := cpuSeconds(r.Server)
	cc1, err2 := cpuSeconds(r.Client)
	switch {
	case err != nil:
		d.Err = err.Error()
	case o.Err != "":
		d.Err = o.Err
	case err1 != nil || err2 != nil:
		d.Err = fmt.Sprint("cpu: ", err1, err2)
	}
	h := h1.Since(h0)
	d.Void, d.LagP99Micros = h.Void(), h.LagQuantile(0.99).Microseconds()
	d.Bytes, d.Seconds = o.Bytes, o.Seconds
	if o.Bytes == 0 {
		return d
	}
	d.Mbit = float64(o.Bytes) * 8 / o.Seconds / 1e6
	gb := float64(o.Bytes) / 1e9
	d.ServerCPU, d.ClientCPU = sc1-sc0, cc1-cc0
	d.ServerCPUPerGB, d.ClientCPUPerGB = d.ServerCPU/gb, d.ClientCPU/gb
	d.ServerPeakRSSMiB, d.ClientPeakRSSMiB = peakRSS(r.Server), peakRSS(r.Client)
	d.Wire = w1.since(w0)
	d.DownOverhead = float64(d.Wire.DownBytes) / float64(o.Bytes)
	d.TotalOverhead = float64(d.Wire.DownBytes+d.Wire.UpBytes) / float64(o.Bytes)
	return d
}

// downloads runs n downloads per row and writes the raw results and a table.
func downloads(t *testing.T, file string, names []string, p speed.Path, size int64, n int) {
	binDir := bin(t)
	if only := os.Getenv("COST_ROWS"); only != "" { // rerun some rows (after void runs)
		names = strings.Split(only, ",")
	}
	var all []Download
	var md strings.Builder
	fmt.Fprintf(&md, "Path %s; one download of %d bytes per run; n = %d. Mean [95 %% CI] (min, max, n).\n\n", p.Name, size, n)
	md.WriteString("| Row | goodput Mbit/s | server CPU s/GB | client CPU s/GB | server peak RSS MiB | client peak RSS MiB | wire down / payload | wire both ways / payload | up packets per down packet | failed or void |\n|---|---|---|---|---|---|---|---|---|---|\n")
	for _, name := range names {
		var mbit, scpu, ccpu, srss, crss, down, total, ack []float64
		var bad []string
		for run := range n {
			dir := filepath.Join(outDir(t), "work", fmt.Sprintf("%s-%s-%d", strings.TrimSuffix(file, ".json"), name, run))
			os.RemoveAll(dir)
			d := download(t, binDir, name, p, size, run, dir)
			all = append(all, d)
			writeJSON(t, file, all)
			t.Logf("%+v", d)
			if d.Err != "" || d.Void != "" {
				bad = append(bad, fmt.Sprintf("run %d: %s %s", run, d.Err, d.Void))
				continue
			}
			os.RemoveAll(dir)
			mbit, scpu, ccpu = append(mbit, d.Mbit), append(scpu, d.ServerCPUPerGB), append(ccpu, d.ClientCPUPerGB)
			srss, crss = append(srss, d.ServerPeakRSSMiB), append(crss, d.ClientPeakRSSMiB)
			down, total = append(down, d.DownOverhead), append(total, d.TotalOverhead)
			ack = append(ack, float64(d.Wire.UpPackets)/float64(d.Wire.DownPackets))
		}
		badText := "none"
		if len(bad) > 0 {
			badText = strings.Join(bad, "; ")
		}
		fmt.Fprintf(&md, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", name, stat(mbit, 1), stat(scpu, 2), stat(ccpu, 2),
			stat(srss, 1), stat(crss, 1), stat(down, 4), stat(total, 4), stat(ack, 3), badText)
		_ = os.WriteFile(filepath.Join(outDir(t), strings.TrimSuffix(file, ".json")+".md"), []byte(md.String()), 0o644)
	}
	t.Log("\n" + md.String())
}

// TestCPU is CPU seconds per GB and peak RSS for a download on a clean 100 Mbit/s 20 ms path.
func TestCPU(t *testing.T) {
	downloads(t, "cpu.json", []string{"rome-newreno", "rome-bbr", "rome-turbo", "hysteria2-bbr", "hysteria2-brutal"},
		clean100, int64(envInt("COST_MB", 250))*1_000_000, envInt("COST_RUNS", 5))
}

// TestPadding is the wire overhead of a download at Rome's padding levels and through Hysteria 2.
func TestPadding(t *testing.T) {
	downloads(t, "padding.json", []string{"rome-bbr", "rome-bbr-pad1", "rome-bbr-pad2", "hysteria2-bbr"},
		clean20, int64(envInt("COST_MB", 75))*1_000_000, envInt("COST_RUNS", 3))
}
