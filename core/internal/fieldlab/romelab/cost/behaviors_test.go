//go:build fieldlab && advlab && linux

package cost

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// TestUDP measures the wire bytes per proxied UDP datagram and the largest payload that crosses in one packet.
func TestUDP(t *testing.T) {
	binDir := bin(t)
	type series struct {
		Size, Sent, Got int
		// UpPackets and UpBytes are everything the client sent while the series ran (pings and acknowledgements too).
		UpPackets, UpBytes uint64
		// CarrierPackets are the up packets of at least Size+28 bytes; CarrierSize their most common IP length.
		CarrierPackets uint64
		CarrierSize    int
		// Overhead is CarrierSize - Size: IP and UDP headers (28) plus everything the proxy adds.
		Overhead int
		// CarrierSizes are the IP lengths of those packets and how many had each.
		CarrierSizes map[int]uint64
	}
	type sizeProbe struct {
		Size, Sent, Got int
		OnePacket       uint64 // up packets of at least Size+28 bytes
	}
	type result struct {
		Row    string
		Series []series
		// MaxOnePacket is the largest payload echoed with each datagram in one packet; Probes the search.
		MaxOnePacket int
		Probes       []sizeProbe
		// Large are payloads beyond that: whether they are echoed at all (fragmented by the proxy).
		Large []sizeProbe
	}
	var results []result
	target := fmt.Sprintf("%s:%d", speed.ServerAddr, echoPort)
	for _, name := range []string{"rome-bbr", "hysteria2-bbr"} {
		b, w := newBridge(t, clean20, 3)
		func() {
			defer b.Close()
			stop, err := startListen(b, b.ServerNS, spec{UDP: echoPort})
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			dir := filepath.Join(outDir(t), "work", "udp-"+name)
			os.RemoveAll(dir)
			r, err := startRow(b, rowNamed(binDir, name), dir, "-udp", "127.0.0.1:5300="+target)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Stop()
			send := func(size, count int) (out, Count) {
				s := spec{Via: "direct", Local: "127.0.0.1:5300", Target: target, Size: size, Count: count, Gap: 10, Wait: 1000}
				if strings.HasPrefix(name, "hysteria") {
					s.Via, s.Proxy = "socks", r.Proxy
				}
				before := w.snap()
				o, err := role(b, b.ClientNS, "udp", s)
				if err != nil {
					t.Fatal(err)
				}
				return o, w.snap().since(before)
			}
			carriers := func(c Count, size int) (n uint64, mode int) {
				var best uint64
				for l := size + 28; l < len(c.sizes[0]); l++ {
					n += c.sizes[0][l]
					if c.sizes[0][l] > best {
						best, mode = c.sizes[0][l], l
					}
				}
				return n, mode
			}
			res := result{Row: name}
			send(64, 20) // open the UDP flow or session, and let the connection settle
			time.Sleep(6 * time.Second)
			for _, size := range []int{64, 512, 1200} {
				o, c := send(size, 200)
				n, mode := carriers(c, size)
				s := series{Size: size, Sent: o.Sent, Got: o.Got, UpPackets: c.UpPackets, UpBytes: c.UpBytes, CarrierPackets: n, CarrierSize: mode, Overhead: mode - size}
				s.CarrierSizes = map[int]uint64{}
				for l := size + 28; l < len(c.sizes[0]); l++ {
					if c.sizes[0][l] > 0 {
						s.CarrierSizes[l] = c.sizes[0][l]
					}
				}
				res.Series = append(res.Series, s)
				t.Logf("%s: %+v", name, s)
			}
			lo, hi := 1000, 1473 // lo passes in one packet, hi does not (1472 + 28 fills the path MTU before any proxy header)
			for hi-lo > 1 {
				mid := (lo + hi) / 2
				o, c := send(mid, 20)
				n, _ := carriers(c, mid)
				res.Probes = append(res.Probes, sizeProbe{Size: mid, Sent: o.Sent, Got: o.Got, OnePacket: n})
				if o.Got >= 18 && n >= 18 {
					lo = mid
				} else {
					hi = mid
				}
			}
			res.MaxOnePacket = lo
			for _, size := range []int{lo + 1, 1472, 2000, 4000} {
				o, c := send(size, 20)
				n, _ := carriers(c, size)
				res.Large = append(res.Large, sizeProbe{Size: size, Sent: o.Sent, Got: o.Got, OnePacket: n})
			}
			t.Logf("%s: largest payload in one packet %d; probes %+v; beyond %+v", name, res.MaxOnePacket, res.Probes, res.Large)
			results = append(results, res)
		}()
	}
	writeJSON(t, "udp.json", results)
}

// TestIdle counts the packets of an idle session for 60 s, after one request and a 5 s pause.
func TestIdle(t *testing.T) {
	binDir := bin(t)
	type result struct {
		Row     string
		Run     int
		Seconds float64
		Count
		Err string `json:",omitempty"`
	}
	var mu sync.Mutex
	var results []result
	names := []string{"hysteria2-bbr", "rome-bbr", "rome-bbr-ping10s", "rome-bbr-pad2", "rome-bbr-pad2-ping10s"}
	runs := envInt("COST_RUNS", 2)
	var wg sync.WaitGroup
	for _, name := range names {
		for run := range runs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res := result{Row: name, Run: run}
				defer func() { mu.Lock(); results = append(results, res); mu.Unlock() }()
				b, w := newBridge(t, clean20, uint64(6000+run))
				defer b.Close()
				stopOrigin, err := speed.StartOrigin(b, "cubic")
				if err != nil {
					res.Err = err.Error()
					return
				}
				defer stopOrigin()
				dir := filepath.Join(outDir(t), "work", fmt.Sprintf("idle-%s-%d", name, run))
				os.RemoveAll(dir)
				r, err := startRow(b, rowNamed(binDir, name), dir)
				if err != nil {
					res.Err = err.Error()
					return
				}
				defer r.Stop()
				if err := speed.CheckVia(b, r.Session); err != nil {
					res.Err = err.Error()
					return
				}
				time.Sleep(5 * time.Second)
				before, began := w.snap(), time.Now()
				time.Sleep(60 * time.Second)
				res.Count, res.Seconds = w.snap().since(before), time.Since(began).Seconds()
				if err := speed.CheckVia(b, r.Session); err != nil { // the session still works afterwards
					res.Err = "after the idle minute: " + err.Error()
				}
			}()
		}
	}
	wg.Wait()
	writeJSON(t, "idle.json", results)
	var md strings.Builder
	md.WriteString("| Row | run | packets up | packets down | bytes up | bytes down | error |\n|---|---|---|---|---|---|---|\n")
	for _, name := range names {
		for _, r := range results {
			if r.Row == name {
				fmt.Fprintf(&md, "| %s | %d | %d | %d | %d | %d | %s |\n", r.Row, r.Run, r.UpPackets, r.DownPackets, r.UpBytes, r.DownBytes, r.Err)
			}
		}
	}
	_ = os.WriteFile(filepath.Join(outDir(t), "idle.md"), []byte(md.String()), 0o644)
	t.Log("\n" + md.String())
}

// setUser rewrites the row's one user line with extra options (or removes the user) and reloads the relay.
func setUser(f romelab.Files, original string, options string, remove bool) (time.Time, error) {
	line := strings.TrimSpace(strings.Split(original, "#")[0]) + " " + options + " # lab\n"
	if remove {
		line = "# no users\n"
	}
	if err := os.WriteFile(f.Users, []byte(line), 0o640); err != nil {
		return time.Time{}, err
	}
	at := time.Now()
	return at, syscall.Kill(f.RelayPID, syscall.SIGHUP)
}

// TestLimits measures Rome's per-user limits: rate=, the end of a session whose user is disabled or removed, and
// sessions=.
func TestLimits(t *testing.T) {
	binDir := bin(t)
	type rateRun struct {
		RateBytesPerSecond int
		LimitMbit, Mbit    float64
		Err                string `json:",omitempty"`
	}
	type endRun struct {
		How string
		// DownloadEndsMs is from the SIGHUP to the last byte the download received; LastDownPacketMs to the last
		// large (over 1000 bytes) server-to-client packet on the bridge.
		DownloadEndsMs, LastDownPacketMs float64
		DownloadErr                      string
		// NewFlow is what a new request through the same client gets afterwards.
		NewFlow string
		Events  string
	}
	type sessionRun struct {
		Limit    int
		Clients  []string // each further client's outcome, in order
		RelayLog string
	}
	var res struct {
		Rate     []rateRun
		End      []endRun
		Sessions []sessionRun
	}
	save := func() { writeJSON(t, "limits.json", res) }
	session := func(seed uint64, tag string, f func(b *speed.Bridge, w *wire, r *row, original string)) {
		b, w := newBridge(t, clean20, seed)
		defer b.Close()
		stopOrigin, err := speed.StartOrigin(b, "cubic")
		if err != nil {
			t.Fatal(err)
		}
		defer stopOrigin()
		dir := filepath.Join(outDir(t), "work", "limits-"+tag)
		os.RemoveAll(dir)
		r, err := startRow(b, rowNamed(binDir, "rome-bbr"), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Stop()
		f(b, w, r, readFile(r.Rome.Users))
	}
	runs := envInt("COST_RUNS", 3)

	// rate=: the user's downlink in bytes per second, against the goodput of a 20 s download on a 20 Mbit/s path.
	for _, rate := range []int{0, 1_250_000, 625_000, 125_000} {
		for run := range runs {
			session(uint64(7000+run), fmt.Sprintf("rate-%d-%d", rate, run), func(b *speed.Bridge, _ *wire, r *row, original string) {
				rr := rateRun{RateBytesPerSecond: rate, LimitMbit: float64(rate) * 8 / 1e6}
				defer func() { res.Rate = append(res.Rate, rr); save(); t.Logf("%+v", rr) }()
				if rate > 0 {
					if _, err := setUser(r.Rome, original, fmt.Sprintf("rate=%d", rate), false); err != nil {
						rr.Err = err.Error()
						return
					}
					time.Sleep(500 * time.Millisecond)
					if _, err := r.RestartClient(nil); err != nil { // a fresh session under the new limit
						rr.Err = err.Error()
						return
					}
				}
				if err := speed.CheckVia(b, r.Session); err != nil {
					rr.Err = err.Error()
					return
				}
				o, err := speed.Run(b, r.Session, speed.Job{Kind: "down", Warm: 5 * time.Second, Measure: 20 * time.Second, Deadline: 90 * time.Second, Sender: "cubic"})
				if err != nil {
					rr.Err = err.Error()
					return
				}
				rr.Mbit = o.Mbit
			})
		}
	}

	// disabled and removed: how long a running download goes on after the SIGHUP.
	for _, how := range []string{"disabled", "removed"} {
		for run := range runs {
			session(uint64(7100+run), fmt.Sprintf("end-%s-%d", how, run), func(b *speed.Bridge, _ *wire, r *row, original string) {
				er := endRun{How: how}
				defer func() { res.End = append(res.End, er); save(); t.Logf("%+v", er) }()
				var lastDown [1]int64
				var hup time.Time
				var mu sync.Mutex
				b.SetFilter(func(pkt []byte, up bool, now time.Time) (bool, bool) {
					if !up && len(pkt) > 1000 {
						mu.Lock()
						lastDown[0] = now.UnixNano()
						mu.Unlock()
					}
					return false, false
				})
				done := make(chan out, 1)
				go func() {
					o, err := role(b, b.ClientNS, "get", spec{Proxy: r.Proxy, Target: fmt.Sprintf("%s:%d", r.Target, speed.OriginBulk), N: 1 << 30})
					if err != nil {
						o.Err = err.Error()
					}
					done <- o
				}()
				time.Sleep(8 * time.Second)
				var err error
				if hup, err = setUser(r.Rome, original, "disabled", how == "removed"); err != nil {
					er.DownloadErr = err.Error()
					return
				}
				select {
				case o := <-done:
					er.DownloadErr = o.Err
					er.DownloadEndsMs = float64(o.LastNs-hup.UnixNano()) / 1e6
				case <-time.After(60 * time.Second):
					er.DownloadErr = "the download was still running 60 s after the SIGHUP"
				}
				time.Sleep(2 * time.Second)
				mu.Lock()
				er.LastDownPacketMs = float64(lastDown[0]-hup.UnixNano()) / 1e6
				mu.Unlock()
				if who, err := speed.Run(b, r.Session, speed.Job{Kind: "who", Deadline: 10 * time.Second}); err != nil {
					er.NewFlow = "fails: " + err.Error()
				} else {
					er.NewFlow = "answered (origin saw " + who.Who + ")"
				}
				time.Sleep(time.Second)
				var keep []string
				for _, l := range strings.Split(readFile(r.Events), "\n") {
					if l != "" && !strings.Contains(l, `"attach"`) {
						keep = append(keep, l)
					}
				}
				er.Events = strings.Join(keep[max(0, len(keep)-6):], "\n")
			})
		}
	}

	// sessions=N: the row's client holds one session; further clients with the same key are started one by one.
	for _, limit := range []int{1, 2} {
		session(7200, fmt.Sprintf("sessions-%d", limit), func(b *speed.Bridge, _ *wire, r *row, original string) {
			sr := sessionRun{Limit: limit}
			defer func() { res.Sessions = append(res.Sessions, sr); save(); t.Logf("%+v", sr) }()
			if _, err := setUser(r.Rome, original, fmt.Sprintf("sessions=%d", limit), false); err != nil {
				t.Fatal(err)
			}
			time.Sleep(500 * time.Millisecond)
			if err := speed.CheckVia(b, r.Session); err != nil {
				sr.Clients = append(sr.Clients, "first client: "+err.Error())
			}
			for i := 1; i <= 2; i++ {
				events := filepath.Join(r.Rome.Dir, fmt.Sprintf("events-%d.jsonl", i))
				socks := fmt.Sprintf("127.0.0.1:%d", romelab.SOCKSPort+i)
				cmd := b.Command(b.ClientNS, filepath.Join(binDir, "cuven-rome-labclient"), "-link", r.Rome.Link,
					"-server", fmt.Sprintf("%s:%d", speed.ServerAddr, romelab.RelayPort), "-socks", socks, "-events", events, "-cc", "bbr")
				logFile, _ := os.Create(filepath.Join(r.Rome.Dir, fmt.Sprintf("client-%d.log", i)))
				cmd.Stdout, cmd.Stderr = logFile, logFile
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				time.Sleep(3 * time.Second)
				request := "answered"
				if _, err := speed.Run(b, speed.Session{Proxy: socks, Target: r.Target}, speed.Job{Kind: "who", Deadline: 10 * time.Second}); err != nil {
					request = "fails: " + err.Error()
				}
				first := strings.SplitN(strings.TrimSpace(readFile(events)), "\n", 2)[0]
				sr.Clients = append(sr.Clients, fmt.Sprintf("client %d: first event %s; client log %q; a request %s",
					i+1, first, strings.TrimSpace(readFile(logFile.Name())), request))
				defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); logFile.Close() }()
			}
			sr.RelayLog = readFile(r.ServerLog)
		})
	}
	save()
}

// TestRemoved repeats the removal of a user under a running download and tells apart "the relay kept the session"
// from "the client kept the local connection open": it counts the server-to-client bytes on the wire from 2 s to
// 10 s after the reload (a 20 Mbit/s download would be about 20 MB; refused logins are a few kB each).
func TestRemoved(t *testing.T) {
	binDir := bin(t)
	type run struct {
		Run int
		// DownloadEndsMs is from the SIGHUP to the driver's last byte; 0 when the driver was still waiting 15 s later.
		DownloadEndsMs float64
		DriverEnded    bool
		DownloadErr    string
		// DownBytes2to10s are the IP bytes the server sent between 2 s and 10 s after the SIGHUP.
		DownBytes2to10s uint64
		FlowFailedEvent bool
		Reload          string // the relay's reload line
		Events          string
	}
	var runs []run
	for i := range envInt("COST_RUNS", 10) {
		func() {
			r := run{Run: i}
			defer func() { runs = append(runs, r); writeJSON(t, "removed.json", runs); t.Logf("%+v", r) }()
			b, w := newBridge(t, clean20, uint64(7100+i))
			defer b.Close()
			stopOrigin, err := speed.StartOrigin(b, "cubic")
			if err != nil {
				t.Fatal(err)
			}
			defer stopOrigin()
			dir := filepath.Join(outDir(t), "work", fmt.Sprintf("removed-%d", i))
			os.RemoveAll(dir)
			row, err := startRow(b, rowNamed(binDir, "rome-bbr"), dir)
			if err != nil {
				t.Fatal(err)
			}
			defer row.Stop()
			original := readFile(row.Rome.Users)
			done := make(chan out, 1)
			go func() {
				o, err := role(b, b.ClientNS, "get", spec{Proxy: row.Proxy, Target: fmt.Sprintf("%s:%d", row.Target, speed.OriginBulk), N: 1 << 30})
				if err != nil {
					o.Err = err.Error()
				}
				done <- o
			}()
			time.Sleep(8 * time.Second)
			hup, err := setUser(row.Rome, original, "", true)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			at2 := w.snap()
			time.Sleep(8 * time.Second)
			r.DownBytes2to10s = w.snap().since(at2).DownBytes
			select {
			case o := <-done:
				r.DriverEnded, r.DownloadErr = true, o.Err
				r.DownloadEndsMs = float64(o.LastNs-hup.UnixNano()) / 1e6
			case <-time.After(5 * time.Second):
				r.DownloadErr = "the driver's connection to the client's SOCKS5 port was still open 15 s after the SIGHUP"
			}
			events := readFile(row.Events)
			r.FlowFailedEvent = strings.Contains(events, "flow_failed")
			var keep []string
			for _, l := range strings.Split(events, "\n") {
				if l != "" && !strings.Contains(l, "attach_failed") {
					keep = append(keep, l)
				}
			}
			r.Events = strings.Join(keep, "\n")
			for _, l := range strings.Split(readFile(row.ServerLog), "\n") {
				if strings.Contains(l, "reload") {
					r.Reload = l
				}
			}
		}()
	}
}
