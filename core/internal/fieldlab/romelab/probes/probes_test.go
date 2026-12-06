//go:build fieldlab && advlab && linux

package probes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func TestMain(m *testing.M) {
	RunRole()
	speed.RunRole()
	os.Exit(m.Run())
}

func requireLab(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" || os.Geteuid() != 0 {
		t.Skip("set CUVEN_FIELDLAB=1 and FIELDLAB_BIN and run as root (see run.sh)")
	}
	for _, name := range []string{"cuven-rome-relay", "cuven-rome-labclient", "hysteria", "fieldlab-site"} {
		if _, err := os.Stat(filepath.Join(bin, name)); err != nil {
			t.Fatalf("%s is missing from FIELDLAB_BIN: run setup.sh and probes/run.sh", name)
		}
	}
	return bin
}

func hashOf(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	d := sha256.Sum256(data)
	return hex.EncodeToString(d[:])
}

func header(bin string) map[string]any {
	h := romelab.Hashes(bin)
	h["fieldlab-site"] = hashOf(filepath.Join(bin, "fieldlab-site"))
	h["probes.test"] = hashOf(self())
	host, _ := os.Hostname()
	return map[string]any{"commit": romelab.Commit(), "binaries_sha256": h, "machine": host, "time": time.Now().UTC().Format(time.RFC3339)}
}

func writeOut(t *testing.T, name string, v any) {
	t.Helper()
	dir := os.Getenv("ROMELAB_OUT_DIR")
	if dir == "" {
		dir = "../results"
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", path)
}

var path20 = speed.ConnectPaths()[0] // clean 20 Mbit/s, 20 ms round trip

func server() (udp, tcp string) {
	a := fmt.Sprintf("%s:443", speed.ServerAddr)
	return a, a
}

// secondAddress gives the client namespace a second address, routed back from the server namespace.
func secondAddress(b *speed.Bridge, name string) error {
	for _, args := range [][]string{
		{"ip", "-n", b.ClientNS, "addr", "add", "10.201.0.3/32", "dev", "lo"},
		{"ip", "-n", b.ServerNS, "route", "add", "10.201.0.3/32", "dev", "fls" + name},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%v: %v: %s", args, err, out)
		}
	}
	return nil
}

// firstFlight returns the datagrams the client at port sent before the server's first datagram to it, and the gaps.
func firstFlight(packets []Packet, port int) (flight [][]byte, gaps []int64, kinds []string) {
	var last time.Time
	for _, p := range packets {
		if !p.UDP {
			continue
		}
		if !p.Up && int(p.DPort) == port {
			break
		}
		if p.Up && int(p.SPort) == port {
			gap := int64(0)
			if !last.IsZero() {
				gap = p.At.Sub(last).Microseconds()
			}
			last = p.At
			flight, gaps = append(flight, p.Payload), append(gaps, gap)
			kinds = append(kinds, fmt.Sprintf("%s/%d", datagramKind(p.Payload), len(p.Payload)))
		}
	}
	return flight, gaps, kinds
}

// answerKinds lists the server's first datagrams to the client at port, for comparison with the answers to a replay.
func answerKinds(packets []Packet, port int) []string {
	var kinds []string
	for _, p := range packets {
		if p.UDP && !p.Up && int(p.DPort) == port && len(kinds) < 12 {
			kinds = append(kinds, fmt.Sprintf("%s/%d", datagramKind(p.Payload), len(p.Payload)))
		}
	}
	return kinds
}

// replayFlight sends flight three ways and records the answers and what reached the sink.
func replayFlight(t *testing.T, b *speed.Bridge, flight [][]byte, gaps []int64, port int, accepts func() []string) map[string]any {
	udp, _ := server()
	out := map[string]any{}
	// The control for each source: a long-header datagram of a reserved QUIC version, which a QUIC server answers
	// with Version Negotiation whatever its state. No answer means the source does not reach the server.
	control := append([]byte{0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 4, 9, 10, 11, 12}, make([]byte, 1181)...)
	for _, c := range []struct {
		name, ip string
		port     int
	}{
		{"another port of the same address", "", 0},
		{"another address (10.201.0.3)", "10.201.0.3", 0},
		{"the same address and port", "", port},
	} {
		// Each replay meets a server that holds no half-open connection for the flight's connection ID: a replay that
		// arrives while an earlier one's handshake is still pending is routed to that connection and dropped.
		time.Sleep(12 * time.Second)
		before := len(accepts())
		var r, ctl map[string]any
		controlPort := 0
		if c.ip != "" {
			controlPort = 40000 // the replay then uses another port of that address
		}
		if c.ip != "" || c.port == 0 {
			if err := Prober(b, Spec{Kind: "send", UDP: udp, Packets: [][]byte{control}, BindIP: c.ip, BindPort: controlPort}, &ctl); err != nil {
				ctl = map[string]any{"error": err.Error()}
			}
		}
		if err := Prober(b, Spec{Kind: "send", UDP: udp, Packets: flight, GapsUS: gaps, BindIP: c.ip, BindPort: c.port}, &r); err != nil {
			out[c.name] = "error: " + err.Error()
			continue
		}
		time.Sleep(1500 * time.Millisecond)
		r["new connections at the sink"] = len(accepts()) - before
		if ctl != nil {
			r["control: version negotiation probe from this address"] = ctl["kinds"]
		}
		out[c.name] = r
	}
	return out
}

func TestProbes(t *testing.T) {
	bin := requireLab(t)
	keep, err := os.MkdirTemp("", "probes-")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("logs in %s", keep)
	out := map[string]any{"header": header(bin), "path": path20.Name}
	udp, tcp := server()
	sink := fmt.Sprintf("%s:%d", speed.ServerAddr, SinkPort)

	t.Run("rome", func(t *testing.T) {
		b, err := speed.StartBridge("pr", path20, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		stopSink, accepts, err := StartSink(b, keep)
		if err != nil {
			t.Fatal(err)
		}
		defer stopSink()
		var files romelab.Files
		row := romelab.Rome{Bin: bin, Label: "rome", ClientBBR: true, LogDir: keep, Started: func(f romelab.Files) { files = f }}
		s, err := row.Start(b)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Stop()
		link, err := os.ReadFile(files.Link)
		if err != nil {
			t.Fatal(err)
		}
		spec := Spec{UDP: udp, TCP: tcp, ServerName: romelab.ServerName, Link: string(link), Sink: sink}
		res := map[string]any{"config": row.Config()}
		for _, kind := range []string{"rome", "suite", "params"} {
			var r any
			sp := spec
			sp.Kind = kind
			if kind == "rome" {
				sp.Timing = 20
			}
			if err := Prober(b, sp, &r); err != nil {
				t.Error(err)
				r = "error: " + err.Error()
			}
			res[kind] = r
			res["sink after "+kind] = accepts()
		}
		// The hand-built 0-RTT flight, captured on the bridge and sent again.
		if err := secondAddress(b, "pr"); err != nil {
			t.Error(err)
		}
		capture := &Capture{Max: 5000}
		b.SetFilter(capture.Filter)
		var early map[string]any
		sp := spec
		sp.Kind = "early"
		before := len(accepts())
		if err := Prober(b, sp, &early); err != nil {
			t.Error(err)
		} else {
			time.Sleep(500 * time.Millisecond)
			early["new connections at the sink (original flight)"] = len(accepts()) - before
			port := int(early["local port"].(float64))
			flight, gaps, kinds := firstFlight(capture.Snapshot(), port)
			early["flight datagrams (kind of first packet/bytes)"] = kinds
			early["server's first datagrams to the original flight"] = answerKinds(capture.Snapshot(), port)
			early["replays"] = replayFlight(t, b, flight, gaps, port, accepts)
		}
		b.SetFilter(nil)
		res["0-RTT flight, built by hand"] = early
		res["sink at the end"] = accepts()
		relayLog, _ := os.ReadFile(files.RelayLog)
		res["relay log"] = strings.Split(strings.TrimSpace(string(relayLog)), "\n")
		out["rome"] = res
	})

	for _, variant := range []string{"masquerade", "masquerade-tcp", "none"} {
		t.Run("hysteria2-"+variant, func(t *testing.T) {
			b, err := speed.StartBridge("ph", path20, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			dir := filepath.Join(keep, "hy2-"+variant)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			h := &Hysteria{Bin: bin, Dir: dir, Variant: variant, Site: variant != "none"}
			defer h.Stop()
			if err := h.Start(b); err != nil {
				t.Fatal(err)
			}
			conf, _ := os.ReadFile(filepath.Join(dir, "hy-server.yaml"))
			spec := Spec{UDP: udp, TCP: tcp, ServerName: romelab.ServerName, Password: h.Password}
			res := map[string]any{"server config": strings.ReplaceAll(string(conf), h.Password, "<password>")}
			for _, kind := range []string{"hy2", "suite", "params"} {
				var r any
				sp := spec
				sp.Kind = kind
				if err := Prober(b, sp, &r); err != nil {
					t.Error(err)
					r = "error: " + err.Error()
				}
				res[kind] = r
			}
			if h.Site {
				// The website the masquerade shows, asked directly (TCP only: the lab site has no HTTP/3).
				site := fmt.Sprintf("%s:%d", speed.ServerAddr, SitePort)
				var r any
				if err := Prober(b, Spec{Kind: "suite", UDP: site, TCP: site, ServerName: romelab.ServerName}, &r); err != nil {
					t.Error(err)
				}
				res["suite of the upstream site itself (TCP 8443)"] = r
			}
			log, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			lines := strings.Split(strings.TrimSpace(string(log)), "\n")
			res["server log lines"] = len(lines)
			res["server log (first 12 lines)"] = lines[:min(len(lines), 12)]
			out["hysteria2-"+variant] = res
		})
	}
	writeOut(t, "2026-12-06-probes.json", out)
}

// TestFirstFlight captures each client's first packets on the bridge and reads them as a passive observer.
func TestFirstFlight(t *testing.T) {
	bin := requireLab(t)
	keep, err := os.MkdirTemp("", "flight-")
	if err != nil {
		t.Fatal(err)
	}
	runs := 3
	out := map[string]any{"header": header(bin), "path": path20.Name, "runs": runs}
	type row struct {
		name  string
		start func(b *speed.Bridge, dir string) (stop func(), err error)
	}
	chromium, err := filepath.Abs("../../../../chrometls/persona/testdata/chromium-158-loopback.json")
	if err != nil {
		t.Fatal(err)
	}
	romeRow := func(carrier, persona string) func(b *speed.Bridge, dir string) (func(), error) {
		return func(b *speed.Bridge, dir string) (func(), error) {
			s, err := romelab.Rome{Bin: bin, Label: "rome-" + carrier, ClientBBR: true, Carrier: carrier, Persona: persona, LogDir: dir}.Start(b)
			if err != nil {
				return nil, err
			}
			return s.Stop, nil
		}
	}
	hyRow := func(variant string) func(b *speed.Bridge, dir string) (func(), error) {
		return func(b *speed.Bridge, dir string) (func(), error) {
			h := &Hysteria{Bin: bin, Dir: dir, Variant: variant, Client: true, Site: true}
			if err := h.Start(b); err != nil {
				h.Stop()
				return nil, err
			}
			return h.Stop, nil
		}
	}
	rows := []row{
		{"rome, carrier Q (lab client)", romeRow("q", "")},
		{"rome, carrier Q (lab client, Chromium 158 persona)", romeRow("q", chromium)},
		{"rome, carrier T (lab client)", romeRow("t", "")},
		{"hysteria2 (official client and server, tlab's configuration)", hyRow("masquerade")},
		{"hysteria2 with Salamander obfs (official client and server)", hyRow("salamander")},
	}
	flights := map[string][]Flight{}
	for _, r := range rows {
		for i := range runs {
			func() {
				b, err := speed.StartBridge("pf", path20, uint64(i+1))
				if err != nil {
					t.Fatal(err)
				}
				defer b.Close()
				capture := &Capture{Max: 200}
				b.SetFilter(capture.Filter)
				dir := filepath.Join(keep, strings.NewReplacer(" ", "_", ",", "", "(", "", ")", "", "'", "").Replace(r.name), fmt.Sprint(i))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				stop, err := r.start(b, dir)
				if err != nil {
					t.Errorf("%s run %d: %v", r.name, i, err)
					flights[r.name] = append(flights[r.name], Flight{Note: "failed to start: " + err.Error()})
					return
				}
				time.Sleep(1500 * time.Millisecond)
				f := Analyze(capture.Snapshot())
				stop()
				flights[r.name] = append(flights[r.name], f)
				t.Logf("%s run %d: %+v", r.name, i, f)
			}()
		}
	}
	out["first flights"] = flights

	// The lab client's own 0-RTT first flight, recorded on the bridge and sent again.
	var replays []map[string]any
	for i := range runs {
		func() {
			name := "pz"
			b, err := speed.StartBridge(name, path20, uint64(i+1))
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if err := secondAddress(b, name); err != nil {
				t.Error(err)
			}
			var files romelab.Files
			s, err := romelab.Rome{Bin: bin, Label: "rome-0rtt", ClientBBR: true, ZeroRTT: true,
				LogDir: filepath.Join(keep, "replay", fmt.Sprint(i)), Started: func(f romelab.Files) { files = f }}.Start(b)
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Stop()
			time.Sleep(1500 * time.Millisecond) // the tickets arrive
			capture := &Capture{Max: 400}
			if _, err := s.RestartClient(func() { b.SetFilter(capture.Filter) }); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(1500 * time.Millisecond)
			packets := capture.Snapshot()
			b.SetFilter(nil)
			res := map[string]any{"run": i}
			events, _ := os.ReadFile(files.Events)
			lines := strings.Split(strings.TrimSpace(string(events)), "\n")
			res["client event log, last session line"] = ""
			for _, l := range lines {
				if strings.Contains(l, "used_0rtt") {
					res["client event log, last session line"] = l
				}
			}
			port := 0
			for _, p := range packets {
				if p.UDP && p.Up && p.DPort == 443 {
					port = int(p.SPort)
					break
				}
			}
			flight, gaps, kinds := firstFlight(packets, port)
			res["flight datagrams (kind of first packet/bytes)"] = kinds
			res["server's first datagrams to the original flight"] = answerKinds(packets, port)
			// Stop the restarted client without a close, so its port is free and the server still holds the session.
			if out, err := exec.Command("pkill", "-KILL", "-f", "cuven-rome-labclient").CombinedOutput(); err != nil {
				res["kill"] = fmt.Sprintf("%v %s", err, out)
			}
			_ = syscall.Kill(files.ClientPID, syscall.SIGKILL)
			time.Sleep(300 * time.Millisecond)
			res["replays"] = replayFlight(t, b, flight, gaps, port, func() []string { return nil })
			replays = append(replays, res)
			t.Logf("0-RTT replay run %d: %v", i, res)
		}()
	}
	out["rome lab client 0-RTT flight replay"] = replays
	writeOut(t, "2026-12-06-probes-firstflight.json", out)
}
