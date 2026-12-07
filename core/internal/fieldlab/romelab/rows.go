//go:build fieldlab && advlab && linux

// Package romelab measures Cuven Rome against Hysteria 2 on fieldlab's emulated paths (DESIGN18 §2, DESIGN20 §7):
// Rome's relay and lab client run as rows of dns's speed cells, next to tlab's Hysteria 2 rows, on the same bridge.
// Everything here is lab-only and runs as root in a session container.
//
// The Rome row executes two binaries from the lab's bin directory (setup.sh builds them): cuven-rome-relay, the relay
// built with the fieldlab tag, and cuven-rome-labclient. The lab client is not the product client.
package romelab

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// ServerName is the TLS server name of the Rome rows (the link carries it and the certificate's pin).
const ServerName = "www.fieldlab.test"

// Ports of the Rome rows: the relay's UDP and TCP port and the lab client's SOCKS5 port.
const (
	RelayPort = 443
	SOCKSPort = 1080
)

// Rome is one Rome row.
type Rome struct {
	// Bin holds cuven-rome-relay and cuven-rome-labclient.
	Bin string
	// Label is the row's name.
	Label string
	// RomeCC is the sender of Rome's connections in default mode, the downlink's: "" (-rome-quic-cc's default, bbrq:
	// the fork's BBRv1 with QUICHE's PROBE_RTT at 0.75 of the BDP), "bbr1" (BBRv1 as ported from Hysteria 2
	// v2.14.0) or "newreno". The relay's -quic-cc, Cuven Solomon's
	// sender, keeps its default (NewReno), as the one-click installer leaves it: Rome's connections change to their
	// sender when they are admitted.
	RomeCC string
	// ClientBBR makes the lab client send with BBRv1 (uploads); otherwise NewReno (-cc newreno).
	ClientBBR bool
	// Turbo asks for 极速模式 at TurboScale times the path's downlink rate (0: 1), as Hysteria 2's Brutal row states
	// the path rate; the user's and the server's caps allow it.
	Turbo      bool
	TurboScale int
	// TurboUp also sends the client's uploads with the turbo controller at TurboScale times the path's uplink rate
	// (-turbo-up-mbps), as Hysteria 2's Brutal row states both rates.
	TurboUp bool
	// Carrier is the lab client's -carrier: "" or "q", "t", "auto".
	Carrier string
	// ZeroRTT keeps the client's state across RestartClient and logs in with the ticket in 0-RTT data.
	ZeroRTT bool
	// NoResume turns resumable flows and session resumption off (-resume=false).
	NoResume bool
	// Padding is the padding level the client asks for.
	Padding int
	// Persona, when set, is a browser persona file the lab client's carrier Q first flight follows (-persona).
	Persona string
	// EgressPolicy keeps Rome's egress policy on (no -rome-lab-allow-private): the lab's origin is then refused.
	EgressPolicy bool
	// RelayArgs and ClientArgs are appended to the two command lines.
	RelayArgs, ClientArgs []string
	// LogDir, when set, keeps each run's files and process output (a subdirectory per row).
	LogDir string
	// Started, when set, is called with the running session's files: for cells that need the logs or the events.
	Started func(Files)
}

// Files are a running Rome row's files.
type Files struct {
	Dir, RelayLog, ClientLog, Events, State, Link, Users string
	// RelayPID and ClientPID are the daemons' process IDs (of ip netns exec, which execs them).
	RelayPID, ClientPID int
}

func (r Rome) Name() string { return r.Label }

func (r Rome) romeCC() string {
	if r.RomeCC == "" {
		return "bbrq"
	}
	return r.RomeCC
}

// Config describes the row.
func (r Rome) Config() string {
	mode := "default mode: Rome's QUIC sender is " + r.romeCC()
	if r.Turbo {
		mode = fmt.Sprintf("turbo (极速模式): the client asks for %d× the path's downlink rate, as the Brutal row states the path rate; Rome's sender otherwise %s", max(r.TurboScale, 1), r.romeCC())
	}
	client := "NewReno"
	switch {
	case r.TurboUp:
		client = "turbo at the path's uplink rate"
	case r.ClientBBR && r.RomeCC == "bbr1":
		client = "BBRv1"
	case r.ClientBBR:
		client = "BBRv1 with PROBE_RTT at 0.75 of the BDP (bbrq)"
	}
	carrier := map[string]string{"": "Q (HTTP/3)", "q": "Q (HTTP/3)", "t": "T (HTTP/2 over TLS over TCP)", "auto": "Q, falling back to T"}[r.Carrier]
	extra := ""
	if r.ZeroRTT {
		extra += " A restarted client keeps its ticket and logs in with it in 0-RTT data."
	}
	if r.Padding > 0 {
		extra += fmt.Sprintf(" Padding level %d.", r.Padding)
	}
	if r.Persona != "" {
		extra += " Carrier Q's first flight follows the browser persona " + filepath.Base(r.Persona) + " (ROME-v1 §4.4)."
	}
	return fmt.Sprintf("Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier %s; %s; the client's own sender (uploads) is %s; key login, pinned certificate with server name, post-quantum key exchange required.%s Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.",
		carrier, mode, client, extra)
}

type proc struct {
	cmd *exec.Cmd
	log *os.File
}

func (p *proc) stop() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
	}
	_ = p.log.Close()
}

func start(b *speed.Bridge, ns, dir, label, binary string, args ...string) (*proc, error) {
	log, err := os.OpenFile(filepath.Join(dir, label+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	cmd := b.Command(ns, binary, args...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	return &proc{cmd: cmd, log: log}, nil
}

// Listening waits until something listens on port in ns: kind is "udp" or "tcp".
func Listening(b *speed.Bridge, ns, kind string, port int) bool {
	flag := map[string]string{"udp": "-Hlnu", "tcp": "-Hlnt"}[kind]
	for range 200 {
		if out, _ := b.Command(ns, "ss", flag, fmt.Sprintf("sport = :%d", port)).Output(); len(bytes.TrimSpace(out)) > 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func output(dir, binary string, args ...string) (string, error) {
	cmd := exec.Command(binary, args...)
	cmd.Dir = dir
	cmd.Env = speed.CleanEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %v: %v: %s", filepath.Base(binary), args, err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// Start brings the relay up in the server namespace and the lab client in the client namespace.
func (r Rome) Start(b *speed.Bridge) (speed.Session, error) {
	var dir string
	var err error
	if r.LogDir != "" {
		dir = filepath.Join(r.LogDir, strings.NewReplacer(" ", "_", "/", "_").Replace(r.Label), fmt.Sprintf("%d", time.Now().UnixNano()))
		err = os.MkdirAll(dir, 0o755)
	} else {
		dir, err = os.MkdirTemp("", "rome-")
	}
	if err != nil {
		return speed.Session{}, err
	}
	fail := func(err error) (speed.Session, error) {
		if r.LogDir == "" {
			os.RemoveAll(dir)
		}
		return speed.Session{}, err
	}
	relay, client := filepath.Join(r.Bin, "cuven-rome-relay"), filepath.Join(r.Bin, "cuven-rome-labclient")
	f := Files{Dir: dir, RelayLog: filepath.Join(dir, "relay.log"), ClientLog: filepath.Join(dir, "client.log"),
		Events: filepath.Join(dir, "events.jsonl"), State: filepath.Join(dir, "state.json"),
		Link: filepath.Join(dir, "link.txt"), Users: filepath.Join(dir, "rome-users")}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := output(dir, relay, "-generate-cert", "-tls-cert", cert, "-tls-key", key,
		"-cert-ip", speed.ServerAddr.String(), "-cert-dns", ServerName); err != nil {
		return fail(err)
	}
	pin, err := output(dir, relay, "-print-pin", "-tls-cert", cert)
	if err != nil {
		return fail(err)
	}
	userLine := filepath.Join(dir, "user.line")
	link, err := output(dir, relay, "-rome-new-user", "-rome-user-out", userLine, "-payload-name", "lab",
		"-payload-host", speed.ServerAddr.String(), "-payload-port", fmt.Sprint(RelayPort), "-payload-sni", ServerName,
		"-payload-pin", pin)
	if err != nil {
		return fail(err)
	}
	line, err := os.ReadFile(userLine)
	if err != nil {
		return fail(err)
	}
	turboMbps := 0
	user := strings.TrimSpace(string(line))
	if r.Turbo {
		turboMbps = max(r.TurboScale, 1) * speed.DownMbps(b.Path)
		user += fmt.Sprintf(" turbo=%d", turboMbps*125_000)
	}
	if err := os.WriteFile(f.Users, []byte(user+" # lab\n"), 0o640); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(f.Link, []byte(link+"\n"), 0o600); err != nil {
		return fail(err)
	}
	site := filepath.Join(dir, "site")
	if err := os.MkdirAll(site, 0o755); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("<!doctype html><title>fieldlab</title><p>It works.\n"), 0o644); err != nil {
		return fail(err)
	}
	relayArgs := []string{"-https3", "-listen", fmt.Sprintf(":%d", RelayPort), "-upstream", "127.0.0.1:51820",
		"-tls-cert", cert, "-tls-key", key, "-rome-users", f.Users, "-rome-0rtt", "-decoy-dir", site}
	if !r.EgressPolicy {
		relayArgs = append(relayArgs, "-rome-lab-allow-private")
	}
	if r.RomeCC != "" {
		relayArgs = append(relayArgs, "-rome-quic-cc", r.RomeCC)
	}
	if r.Turbo {
		relayArgs = append(relayArgs, "-rome-turbo-max-mbps", fmt.Sprint(turboMbps))
	}
	relayArgs = append(relayArgs, r.RelayArgs...)
	server, err := start(b, b.ServerNS, dir, "relay", relay, relayArgs...)
	if err != nil {
		return fail(err)
	}
	if !Listening(b, b.ServerNS, "udp", RelayPort) {
		server.stop()
		out, _ := os.ReadFile(f.RelayLog)
		return fail(fmt.Errorf("relay not ready: %s", out))
	}
	f.RelayPID = server.cmd.Process.Pid
	clientArgs := []string{"-link", f.Link, "-server", fmt.Sprintf("%s:%d", speed.ServerAddr, RelayPort),
		"-socks", fmt.Sprintf("127.0.0.1:%d", SOCKSPort), "-events", f.Events}
	if r.Carrier != "" {
		clientArgs = append(clientArgs, "-carrier", r.Carrier)
	}
	if r.Persona != "" {
		clientArgs = append(clientArgs, "-persona", r.Persona)
	}
	switch {
	case r.ClientBBR && r.RomeCC == "bbr1":
		clientArgs = append(clientArgs, "-cc", "bbr") // BBRv1 both ways, as Hysteria 2 has it
	case r.ClientBBR:
		clientArgs = append(clientArgs, "-cc", "bbrq")
	default:
		clientArgs = append(clientArgs, "-cc", "newreno") // the lab client's default is bbrq
	}
	if r.Turbo {
		clientArgs = append(clientArgs, "-turbo-mbps", fmt.Sprint(turboMbps))
	}
	if r.TurboUp {
		clientArgs = append(clientArgs, "-turbo-up-mbps", fmt.Sprint(max(r.TurboScale, 1)*speed.UpMbps(b.Path)))
	}
	if r.ZeroRTT {
		clientArgs = append(clientArgs, "-state", f.State, "-0rtt")
	}
	if r.NoResume {
		clientArgs = append(clientArgs, "-resume=false")
	}
	if r.Padding > 0 {
		clientArgs = append(clientArgs, "-padding", fmt.Sprint(r.Padding))
	}
	clientArgs = append(clientArgs, r.ClientArgs...)
	startClient := func() (*proc, error) {
		p, err := start(b, b.ClientNS, dir, "client", client, clientArgs...)
		if err != nil {
			return nil, err
		}
		if !Listening(b, b.ClientNS, "tcp", SOCKSPort) {
			p.stop()
			out, _ := os.ReadFile(f.ClientLog)
			events, _ := os.ReadFile(f.Events)
			return nil, fmt.Errorf("client not ready: %s %s", out, events)
		}
		return p, nil
	}
	c, err := startClient()
	if err != nil {
		server.stop()
		return fail(err)
	}
	f.ClientPID = c.cmd.Process.Pid
	if r.Started != nil {
		r.Started(f)
	}
	s := speed.Session{Proxy: fmt.Sprintf("127.0.0.1:%d", SOCKSPort), Target: speed.ServerAddr, Via: speed.ServerAddr}
	s.Stop = func() {
		c.stop()
		server.stop()
		if r.LogDir == "" {
			os.RemoveAll(dir)
		}
	}
	s.RestartClient = func(beforeStart func()) (time.Duration, error) {
		c.stop()
		if !r.ZeroRTT {
			os.Remove(f.State)
		}
		if beforeStart != nil {
			beforeStart()
		}
		began := time.Now()
		next, err := startClient()
		if err != nil {
			return 0, err
		}
		c = next
		return time.Since(began), nil
	}
	return s, nil
}

// Rows are the named rows of the Rome-against-Hysteria 2 tables. bin is the lab's bin directory, keep an optional
// directory for each run's logs.
func Rows(bin, keep string) map[string]speed.Protocol {
	rome := func(label string, r Rome) speed.Protocol {
		r.Bin, r.Label, r.LogDir = bin, label, keep
		return r
	}
	return map[string]speed.Protocol{
		// The download rows. rome-bbr is Rome's default configuration (bbrq: BBRv1 with PROBE_RTT at 0.75 of the
		// BDP); rome-bbr1 and rome-newreno set -rome-quic-cc bbr1 and newreno. Uploads are the client's sender: NewReno with rome-newreno, BBRv1 with the others.
		"rome-newreno": rome("rome-newreno", Rome{RomeCC: "newreno"}),
		"rome-bbr":     rome("rome-bbr", Rome{ClientBBR: true}),
		"rome-bbr1":    rome("rome-bbr1", Rome{RomeCC: "bbr1", ClientBBR: true}), // BBRv1 as Hysteria 2 has it
		"rome-turbo":   rome("rome-turbo", Rome{Turbo: true, TurboUp: true, ClientBBR: true}),
		// Carrier T, and variants for the connect cells.
		"rome-bbr-t":    rome("rome-bbr-t", Rome{ClientBBR: true, Carrier: "t"}),
		"rome-bbr-0rtt": rome("rome-bbr-0rtt", Rome{ClientBBR: true, ZeroRTT: true}),
		// Hysteria 2 as tlab configured it from its documentation: BBR without a stated bandwidth, Brutal with the
		// path's rate.
		"hysteria2-bbr":    speedrows.Rival{Protocol: configs.Hysteria2BBR, Bin: bin, LogDir: keep},
		"hysteria2-brutal": speedrows.Rival{Protocol: configs.Hysteria2Brutal, Bin: bin, LogDir: keep},
	}
}

// DefaultRows are the five rows of the throughput tables, in table order.
var DefaultRows = []string{"rome-newreno", "rome-bbr", "rome-turbo", "hysteria2-bbr", "hysteria2-brutal"}
