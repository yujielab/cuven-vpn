//go:build fieldlab && advlab && linux

// Command cuven-ipblock runs the IP-block cells (core/internal/fieldlab/speed/ipblock.go; R18 robustness, sub-track
// ipblock): a relay address, one address:port of it, or UDP to it is blocked while an inner download runs (or before
// the client starts), and each row's recovery is recorded. It needs root and the pinned rivals (scripts/lab).
//
//	cuven-ipblock -bin DIR -out OUT -kinds port,addr,udp,cold -n 10 -rows solomon,solomon-2addr,hysteria2-bbr-hop
//	cuven-ipblock -out OUT -report        # OUT/IPBLOCK.md from OUT/runs.jsonl (no lab, no root)
//
// Rows are appended to OUT/runs.jsonl as they finish; a rerun of the same command continues where it stopped.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/matrix"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func main() {
	speed.RunBlockDriver()
	speed.RunRole()
	bin := flag.String("bin", os.Getenv("FIELDLAB_BIN"), "directory of the pinned rival binaries")
	out := flag.String("out", "ipblock-out", "output directory")
	kinds := flag.String("kinds", "port,addr,udp,cold", "blocks: port (the address:port in use), addr (the whole first address), udp (UDP to the relay), cold (addr, before the client starts); none and pages block nothing (a download, or page loads, for the window: the hop's false moves and cost); probe: the active-probe cell")
	rowsFlag := flag.String("rows", "", "rows, comma-separated (see -list); a Solomon row may be Label=<matrix spec>[,addr2:1][,relay2:1][,hop:1]; rows are separated by ';' when one contains '='")
	n := flag.Int("n", 10, "runs per row and block")
	maxRuns := flag.Int("maxruns", 0, "index cap per row and block (void runs are rerun up to it; 0: 2n)")
	warm := flag.Duration("warm", 8*time.Second, "download before the block")
	after := flag.Duration("after", 60*time.Second, "window after the block")
	warmJitter := flag.Duration("warm-jitter", 0, "add to -warm a time in [0, this), fixed per run index and the same for every row: the block then falls at a random phase of a row's own timers (Hysteria 2's hop interval)")
	sender := flag.String("sender", "cubic", "inner TCP congestion control")
	relay := flag.String("relay", "", "prebuilt cuven-wg-relay (empty: build from this checkout)")
	report := flag.Bool("report", false, "write OUT/IPBLOCK.md from OUT/runs.jsonl and exit")
	stopAfter := flag.Duration("stop-after", 0, "end cleanly at the first run boundary after this long (rerun to continue)")
	list := flag.Bool("list", false, "list the built-in rows and exit")
	pathKey := flag.String("path", "clean", "the matrix path class the cell runs on (clean, loss1, loss3, loss10, ...); the published block cells use clean")
	flag.Parse()
	if *list {
		for _, name := range rivalNames() {
			fmt.Println(name)
		}
		fmt.Println("solomon, solomon-2addr (standard rows); or Label=obf:1,...[,addr2:1][,relay2:1][,hop:1]: two addresses of one relay, two relays, a redirected UDP port range")
		return
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		die(err)
	}
	log := filepath.Join(*out, "runs.jsonl")
	if *report {
		runs, err := readRuns(log)
		if err != nil {
			die(err)
		}
		if err := os.WriteFile(filepath.Join(*out, "IPBLOCK.md"), []byte(markdown(runs, *after)), 0o644); err != nil {
			die(err)
		}
		fmt.Println(filepath.Join(*out, "IPBLOCK.md"))
		return
	}
	if *maxRuns == 0 {
		*maxRuns = 2 * *n
	}
	relayBin := *relay
	if relayBin == "" {
		dir, err := os.MkdirTemp("", "ipblock-relay-")
		if err != nil {
			die(err)
		}
		if relayBin, err = speed.BuildRelay(dir); err != nil {
			die(err)
		}
	}
	sep := ","
	if strings.ContainsAny(*rowsFlag, "=;") {
		sep = ";"
	}
	var rows []speed.BlockRow
	for _, name := range strings.Split(*rowsFlag, sep) {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		row, err := rowOf(name, *bin, relayBin)
		if err != nil {
			die(err)
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		die(fmt.Errorf("no rows (-rows)"))
	}
	done, err := readRuns(log)
	if err != nil && !os.IsNotExist(err) {
		die(err)
	}
	f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		die(err)
	}
	defer f.Close()
	path := speed.MatrixPaths()[0].Path // clean: 20 Mbit/s, 80 ms
	found := *pathKey == "clean"
	for _, mp := range speed.MatrixPaths() {
		if mp.Key == *pathKey {
			path, found = mp.Path, true
		}
	}
	if !found {
		die(fmt.Errorf("unknown path class %q", *pathKey))
	}
	if *kinds == "probe" {
		// The active-probe cell: which UDP ports of the relay answer a QUIC long-header packet.
		pf, err := os.OpenFile(filepath.Join(*out, "probes.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			die(err)
		}
		defer pf.Close()
		ports := []int{443, speed.HopFirst, speed.HopFirst + 37, speed.HopLast, speed.HopLast + 1, 8443}
		for i := 0; i < *n; i++ {
			for _, row := range rows {
				r := speed.RunProbe(path, row, uint64(0x9b0be000+i), ports)
				line, _ := json.Marshal(r)
				if _, err := pf.Write(append(line, '\n')); err != nil {
					die(err)
				}
				fmt.Fprintf(os.Stderr, "%s probe #%d %-34s %v %s%s\n", time.Now().Format("15:04:05"), i, r.Row, r.Answered, r.Void, r.Err)
			}
		}
		return
	}
	set := speed.BlockSettings{Sender: *sender, Warm: *warm, After: *after}
	started := time.Now()
	// Index-major, so every row of a block shares the host's state over time.
	for _, kind := range strings.Split(*kinds, ",") {
		kind = strings.TrimSpace(kind)
		for i := 0; i < *maxRuns; i++ {
			for _, row := range rows {
				name := row.Protocol.Name()
				kept, have := 0, false
				for _, r := range done {
					if r.Row == name && r.Kind == kind && (r.Path == *pathKey || r.Path == "" && *pathKey == "clean") {
						if r.Void == "" {
							kept++
						}
						have = have || r.Index == i
					}
				}
				if kept >= *n || have {
					continue
				}
				if *stopAfter > 0 && time.Since(started) > *stopAfter {
					fmt.Fprintln(os.Stderr, "stopped at -stop-after; run the same command to continue")
					os.Exit(3)
				}
				set := set
				if *warmJitter > 0 {
					// A fixed fraction per index (Knuth's multiplicative hash of it), so a rerun repeats the phases.
					frac := float64(uint32(i+1)*2654435761) / (1 << 32)
					set.Warm += time.Duration(frac * float64(*warmJitter))
				}
				r := speed.RunBlock(path, row, speed.BlockKind(kind), set, i, uint64(0x1b10c000+i))
				r.WarmSeconds = set.Warm.Seconds()
				r.Path = *pathKey
				done = append(done, r)
				line, _ := json.Marshal(r)
				if _, err := f.Write(append(line, '\n')); err != nil {
					die(err)
				}
				fmt.Fprintf(os.Stderr, "%s %-5s #%d %-34s recover %.0f ms (ok %t) stall %.0f ms %.1f MB survived %t avail %.2f %s%s\n",
					time.Now().Format("15:04:05"), kind, i, name, r.RecoverMs, r.Recovered, r.StallMs, r.MB, r.Survived, r.Availability, r.Void, r.Err)
			}
		}
	}
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "cuven-ipblock:", err)
	os.Exit(1)
}

func readRuns(path string) ([]speed.BlockRun, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var runs []speed.BlockRun
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<24)
	for s.Scan() {
		var r speed.BlockRun
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}
	return runs, s.Err()
}

// rowOf builds one row by name.
func rowOf(name, bin, relay string) (speed.BlockRow, error) {
	if r, ok := rivals[name]; ok {
		row := r(bin)
		if dir := os.Getenv("FIELDLAB_IPBLOCK_LOGDIR"); dir != "" {
			// Keep the rival's rendered configuration and its processes' output (the last run's).
			if rival, ok := row.Protocol.(speedrows.Rival); ok {
				rival.LogDir = filepath.Join(dir, name)
				row.Protocol = rival
			}
		}
		return row, nil
	}
	spec := name
	switch name {
	case "solomon":
		spec = "标准=obf:1,transport:0,cc:0,ref:1"
	case "solomon-2addr":
		spec = "标准 2 addresses=obf:1,transport:0,cc:0,addr2:1"
	}
	if !strings.Contains(spec, "=") {
		return speed.BlockRow{}, fmt.Errorf("unknown row %q (see -list)", name)
	}
	// The lab's own keys come off before the matrix's parser sees the row.
	var keep []string
	addr2, hop, relay2, shortOnly := false, false, false, false
	label, kv, _ := strings.Cut(spec, "=")
	for _, f := range strings.Split(kv, ",") {
		switch strings.TrimSpace(f) {
		case "addr2:1":
			addr2 = true
		case "hop:1":
			hop = true
		case "relay2:1":
			relay2 = true
		case "hop:short":
			hop, shortOnly = true, true
		default:
			keep = append(keep, f)
		}
	}
	if hop {
		// noGSO: see the note at hysteriaHop.
		keep = append(keep, fmt.Sprintf("relay:-hop-ports=%d-%d", speed.HopFirst, speed.HopLast), "env:"+noGSO)
	}
	// Every Solomon row's client appends its reactive-hop counters where RunBlock reads them.
	keep = append(keep, "env:FIELDLAB_IPBLOCK_STATS="+speed.BlockHopStatsFile)
	ps, err := matrix.ParseSolomon(label+"="+strings.Join(keep, ","), relay)
	if err != nil || len(ps) != 1 {
		return speed.BlockRow{}, fmt.Errorf("row %q: %v", name, err)
	}
	s := ps[0].(speed.Solomon)
	row := speed.BlockRow{}
	if addr2 {
		s.Endpoint, s.Listen = speed.RelayName+":443", ":443"
		s.Mode.Note += "; endpoint " + speed.RelayName + ":443 (two A records), relay on both addresses"
	}
	if relay2 {
		s.Endpoint = speed.RelayName + ":443"
		s.Listen, s.SecondListen = speed.ServerAddr.String()+":443", speed.AltServerAddr.String()+":443"
		s.Mode.Note += "; endpoint " + speed.RelayName + ":443 (two A records), one relay process per address (same keys)"
	}
	if hop {
		row.Prepare = func(b *speed.Bridge) error { return b.RedirectPorts(speed.HopFirst, speed.HopLast, 443) }
		s.Mode.Note += fmt.Sprintf("; UDP %d-%d redirected to :443", speed.HopFirst, speed.HopLast)
		if shortOnly {
			row.Prepare = func(b *speed.Bridge) error { return b.RedirectShortHeaders(speed.HopFirst, speed.HopLast, 443) }
			s.Mode.Note += " for QUIC short-header packets only (the range answers no Initial)"
		}
	}
	row.Protocol = s
	return row, nil
}

func rivalNames() []string {
	var names []string
	for name := range rivals {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func plain(p configs.Protocol) func(string) speed.BlockRow {
	return func(bin string) speed.BlockRow {
		return speed.BlockRow{Protocol: speedrows.Rival{Protocol: p, Bin: bin}}
	}
}

// edit rewrites one rendered file.
func edit(path string, f func(string) (string, error)) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s, err := f(string(b))
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(s), 0o644)
}

func replaceOnce(s, old, new string) (string, error) {
	if strings.Count(s, old) != 1 {
		return "", fmt.Errorf("expected one %q in the rendered configuration", old)
	}
	return strings.Replace(s, old, new, 1), nil
}

// noGSO turns off UDP segmentation offload in a quic-go server. On the session containers' kernel a UDP GSO send
// whose source port the redirect (REDIRECT's reverse NAT) must rewrite is dropped: measured, a redirected Hysteria 2
// or Solomon download falls from 20 Mbit/s to about 0.4 Mbit/s within seconds, and runs at 20 Mbit/s with this set.
// Every row that uses the redirected range gets it on its server, so the range itself costs no row anything.
const noGSO = "QUIC_GO_DISABLE_GSO=true"

// hysteriaHop is Hysteria 2 with its documented port hopping: the client's server is address:first-last, the
// server's firewall redirects the range to its port; interval is transport.udp.hopInterval ("": the default, 30 s).
func hysteriaHop(label, interval string) func(string) speed.BlockRow {
	return func(bin string) speed.BlockRow {
		r := speedrows.Rival{Protocol: configs.Hysteria2BBR, Bin: bin, Label: label,
			Patch: func(_ *speed.Bridge, dir string, lab configs.Lab, setup *configs.Setup) error {
				setup.Server.Daemon.Env = append(setup.Server.Daemon.Env, noGSO)
				return edit(filepath.Join(dir, "hy-client.yaml"), func(s string) (string, error) {
					server := fmt.Sprintf("server: %s:%d\n", lab.ServerIP, lab.ServerPort)
					s, err := replaceOnce(s, server, fmt.Sprintf("server: %s:%d-%d\n", lab.ServerIP, speed.HopFirst, speed.HopLast))
					if interval != "" {
						s += "transport:\n  udp:\n    hopInterval: " + interval + "\n"
					}
					return s, err
				})
			}}
		return speed.BlockRow{Protocol: r,
			Prepare: func(b *speed.Bridge) error { return b.RedirectPorts(speed.HopFirst, speed.HopLast, 443) }}
	}
}

// hysteriaListenAll makes the rendered Hysteria 2 server listen on every address of its namespace.
func hysteriaListenAll(dir string, lab configs.Lab) error {
	return edit(filepath.Join(dir, "hy-server.yaml"), func(s string) (string, error) {
		return replaceOnce(s, fmt.Sprintf("listen: %s:%d\n", lab.ServerIP, lab.ServerPort), fmt.Sprintf("listen: :%d\n", lab.ServerPort))
	})
}

// hysteriaName is Hysteria 2 whose client is given the relay's name (two A records) instead of an address.
func hysteriaName(bin string) speed.BlockRow {
	return speed.BlockRow{Protocol: speedrows.Rival{Protocol: configs.Hysteria2BBR, Bin: bin, Label: "hysteria2-bbr, server by name (2 A records)",
		Patch: func(_ *speed.Bridge, dir string, lab configs.Lab, _ *configs.Setup) error {
			if err := hysteriaListenAll(dir, lab); err != nil {
				return err
			}
			return edit(filepath.Join(dir, "hy-client.yaml"), func(s string) (string, error) {
				return replaceOnce(s, fmt.Sprintf("server: %s:%d\n", lab.ServerIP, lab.ServerPort), fmt.Sprintf("server: %s:%d\n", speed.RelayName, lab.ServerPort))
			})
		}}}
}

// urltest is what a rival's user does about a blocked address today: a client-side server group. sing-box's
// urltest outbound over two Hysteria 2 outbounds, one per relay address, probing through each every interval ("":
// sing-box's default, 3 m) and using the faster.
func urltest(label, interval string) func(string) speed.BlockRow {
	return func(bin string) speed.BlockRow {
		return speed.BlockRow{Protocol: speedrows.Rival{Protocol: configs.Hysteria2BBR, Bin: bin, Label: label,
			Patch: func(b *speed.Bridge, dir string, lab configs.Lab, setup *configs.Setup) error {
				if err := hysteriaListenAll(dir, lab); err != nil {
					return err
				}
				raw, err := os.ReadFile(filepath.Join(dir, "hy-client.yaml"))
				if err != nil {
					return err
				}
				var password, ca string
				for _, line := range strings.Split(string(raw), "\n") {
					if v, ok := strings.CutPrefix(line, "auth: "); ok {
						password = strings.TrimSpace(v)
					}
					if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ca: "); ok {
						ca = strings.TrimSpace(v)
					}
				}
				if password == "" || ca == "" {
					return fmt.Errorf("urltest: no auth or ca in the rendered Hysteria 2 client")
				}
				const probe = "18204"
				if err := b.Start204(":" + probe); err != nil {
					return err
				}
				if err := b.AddClientDefaultRoute(); err != nil {
					return err
				}
				outbound := func(tag, addr string) map[string]any {
					return map[string]any{"type": "hysteria2", "tag": tag, "server": addr, "server_port": lab.ServerPort, "password": password,
						"tls": map[string]any{"enabled": true, "server_name": lab.ServerName, "certificate_path": ca}}
				}
				group := map[string]any{"type": "urltest", "tag": "auto", "outbounds": []string{"a", "b"},
					"url": "http://" + lab.ServerIP + ":" + probe + "/generate_204"}
				if interval != "" {
					group["interval"] = interval
				}
				conf := map[string]any{
					"log":       map[string]any{"level": "info"},
					"inbounds":  []any{map[string]any{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": lab.SOCKSPort}},
					"outbounds": []any{group, outbound("a", lab.ServerIP), outbound("b", speed.AltServerAddr.String())},
					"route":     map[string]any{"final": "auto"},
				}
				data, _ := json.MarshalIndent(conf, "", "  ")
				file := filepath.Join(dir, "urltest-client.json")
				if err := os.WriteFile(file, data, 0o644); err != nil {
					return err
				}
				setup.Client.Daemon = configs.Command{Binary: "sing-box", Args: []string{"run", "-c", file}}
				return nil
			}}}
	}
}

var rivals = map[string]func(bin string) speed.BlockRow{
	"hysteria2-bbr":        plain(configs.Hysteria2BBR),
	"hysteria2-brutal":     plain(configs.Hysteria2Brutal),
	"tuic-v5":              plain(configs.TUIC),
	"wireguard":            plain(configs.WireGuard),
	"vless-reality-vision": plain(configs.VLESSReality),
	"hysteria2-bbr-hop":    hysteriaHop("hysteria2-bbr, port hopping (30 s, the default)", ""),
	"hysteria2-bbr-hop5":   hysteriaHop("hysteria2-bbr, port hopping (5 s, the documented minimum)", "5s"),
	"hysteria2-bbr-name":   hysteriaName,
	"urltest-hy2":          urltest("sing-box urltest over 2 × hysteria2 (3 m, the default)", ""),
	"urltest-hy2-10s":      urltest("sing-box urltest over 2 × hysteria2 (10 s)", "10s"),
}

// markdown is the report: one table per block.
func markdown(runs []speed.BlockRun, after time.Duration) string {
	var b strings.Builder
	b.WriteString("# IP-block cells\n\nEach figure is the mean and its 95 % Student-t interval over the kept runs (n). A run in which the row " +
		"never came back counts at the window (" + after.String() + ") for the recovery and the stall.\n")
	titles := map[string]string{
		"port": "address:port block (TCP and UDP to the address and port the client's latest packet went to)",
		"addr": "address block (everything to the first relay address; the second stays reachable)",
		"udp":  "UDP block (UDP to both relay addresses; TCP passes)",
		"cold": "address block before the client starts (figure: client launch to the first inner response byte)",
	}
	for _, kind := range []string{"port", "addr", "udp", "cold"} {
		var names []string
		byRow := map[string][]speed.BlockRun{}
		for _, r := range runs {
			if r.Kind != kind || r.Void != "" {
				continue
			}
			if _, ok := byRow[r.Row]; !ok {
				names = append(names, r.Row)
			}
			byRow[r.Row] = append(byRow[r.Row], r)
		}
		if len(names) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n| Row | n | came back | recovery, ms | longest download stall, ms | MB in the window | running download survived | new-connection availability |\n|---|---|---|---|---|---|---|---|\n", titles[kind])
		for _, name := range names {
			rs := byRow[name]
			var rec, stall, mb, avail []float64
			back, survived := 0, 0
			for _, r := range rs {
				rec, stall, mb, avail = append(rec, r.RecoverMs), append(stall, r.StallMs), append(mb, r.MB), append(avail, r.Availability)
				if r.Recovered {
					back++
				}
				if r.Survived {
					survived++
				}
			}
			cell := func(v []float64, format string) string {
				s := fieldlab.Summarize(v)
				return fmt.Sprintf(format+" ± "+format, s.Mean, (s.Hi-s.Lo)/2)
			}
			if kind == "cold" {
				fmt.Fprintf(&b, "| %s | %d | %d/%d | %s | – | – | – | – |\n", name, len(rs), back, len(rs), cell(rec, "%.0f"))
				continue
			}
			fmt.Fprintf(&b, "| %s | %d | %d/%d | %s | %s | %s | %d/%d | %s |\n", name, len(rs), back, len(rs),
				cell(rec, "%.0f"), cell(stall, "%.0f"), cell(mb, "%.1f"), survived, len(rs), cell(avail, "%.2f"))
		}
	}
	return b.String()
}
