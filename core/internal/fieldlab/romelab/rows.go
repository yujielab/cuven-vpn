//go:build fieldlab && advlab && linux

// Package romelab measures Cuven Rome against Hysteria 2 on fieldlab's emulated paths (DESIGN18 §2, DESIGN20 §7):
// Rome's relay and lab client run as rows of dns's speed cells, next to tlab's Hysteria 2 rows, on the same bridge.
// Everything here is lab-only and runs as root in a session container.
//
// The Rome row executes two binaries from the lab's bin directory (setup.sh builds them): cuven-rome-relay, the relay
// built with the fieldlab tag, and cuven-rome-labclient. The lab client is not the product client. A row with
// Product set runs the product client instead (romecore: the app's mobile.Engine on a Rome session, fed from a TUN
// device; cuven-romecore-labclient in the same directory).
package romelab

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romecore"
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
	// TurboMbps, when set, is the turbo rate in Mbit/s whatever the path's rate (TurboScale is then unused).
	TurboMbps int
	// Carrier is the lab client's -carrier: "" or "q", "t", "auto". With Product it is the engine's transport
	// preference: "" or "auto" 自动 (carrier Q first, T the fallback), "t" 优先 TCP (carrier T first, Q the fallback),
	// "q" 仅 HTTPS/3 (carrier Q only).
	Carrier string
	// Product runs the product client (romecore: the app's mobile.Engine fed from a TUN device) in place of the lab
	// client. The engine decides what the lab client's switches set: RomeCC still names the relay's sender, but
	// ClientBBR, TurboUp, NoResume, Padding and Persona do nothing; ZeroRTT keeps the engine's resumption state across
	// RestartClient (-tickets, as the app keeps it in the keychain). ClientArgs are cuven-romecore-labclient's (-exp,
	// -dial-first, -high-security, -block-lan). The product client never asks for turbo: Turbo then only makes the relay offer it.
	Product bool
	// ClientEnv are extra KEY=VALUE variables of the client process (either client). The product client starts with
	// QUIC_GO_DISABLE_GSO=true, as the Solomon rows and the rivals' clients do (no client-side GSO, as on iOS); an
	// entry here overrides it. RelayEnv are the relay's.
	ClientEnv, RelayEnv []string
	// RelayExp and ClientExp are Cuven Rome's experiment switches (core/rome/exp; "name" or "name=value"): the
	// relay's -rome-exp and the product client's CUVEN_ROME_EXP (mobile.SetRomeExperiments), each joined with ",".
	RelayExp, ClientExp []string
	// Ref marks the row as the cells' reference (speed.Referencer): the paired verdicts compare every row with it.
	Ref bool
	// ProductStarted, when set, is called with each started product client (the first and every restart).
	ProductStarted func(*romecore.Running)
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

// NoUDP implements speed.UDPless: the lab client's SOCKS5 offers CONNECT only (its UDP is fixed forwarders, -udp),
// so the UDP cells do not run it. The product client carries the device's UDP from its TUN device.
func (r Rome) NoUDP() string {
	if r.Product {
		return ""
	}
	return "cuven-rome-labclient's SOCKS5 has no UDP ASSOCIATE (the product-client row carries UDP)"
}

// Reference implements speed.Referencer.
func (r Rome) Reference() bool { return r.Ref }

// Version is the checkout the relay and the client are built from.
func (r Rome) Version() string {
	client := "cuven-rome-labclient"
	if r.Product {
		client = romecore.Binary + " (mobile.Engine)"
	}
	commit, dirty, _ := strings.Cut(Commit(), "+")
	if len(commit) > 8 {
		commit = commit[:8]
	}
	if dirty != "" {
		commit += "+" + dirty
	}
	return "ROME-v1, cuven-wg-relay and " + client + " from this checkout (" + commit + ")"
}

// Binary is the SHA-256 of the row's client binary.
func (r Rome) Binary() string {
	name := "cuven-rome-labclient"
	if r.Product {
		name = romecore.Binary
	}
	data, err := os.ReadFile(filepath.Join(r.Bin, name))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// Crossing implements speed.Crosser: what carries the row's traffic across the path.
func (r Rome) Crossing(sender, nsDefault string) string {
	down := "the relay's QUIC " + r.romeCC()
	if r.Turbo && !r.Product {
		down = "the relay's turbo (fixed rate), else QUIC " + r.romeCC()
	}
	up := "the client's QUIC NewReno"
	switch {
	case r.Product:
		up = "the client's QUIC " + r.productUpload()
	case r.TurboUp:
		up = "the client's turbo (fixed rate)"
	case r.ClientBBR && r.RomeCC == "bbr1":
		up = "the client's QUIC BBRv1 (-cc bbr)"
	case r.ClientBBR:
		up = "the client's QUIC bbrq (BBRv1 with PROBE_RTT at 0.75 of the BDP, -cc bbrq)"
	}
	tcp := "the carrier's TCP (download: the relay's; upload: the client namespace's default " + nsDefault + ")"
	how := "carrier Q: download " + down + ", upload " + up
	switch {
	case r.Carrier == "t":
		how = "carrier T: " + tcp
		if r.Product {
			how += "; carrier Q (as above) if T fails"
		}
	case r.Carrier == "auto" || r.Product && r.Carrier == "":
		how += "; if Q fails, carrier T: " + tcp
	}
	return how + "; the proxied TCP's " + sender + " ends at each end (the relay dials the origin)"
}

func (r Rome) turboMbps(b *speed.Bridge) int {
	if r.TurboMbps > 0 {
		return r.TurboMbps
	}
	return max(r.TurboScale, 1) * speed.DownMbps(b.Path)
}

// transport is the product engine's SetTransportPreference for Carrier.
func (r Rome) transport() int {
	return map[string]int{"": 0, "auto": 0, "t": 1, "q": 2}[r.Carrier]
}

// productUpload names the product client's uplink sender on carrier Q: the fork's BBRv1 (quic-go's
// CongestionControlBBR) unless the row's client switches name up-cc (romeclient/upcc.go), which gives the uplink
// romecc's sender (up-cc alone: bbrq).
func (r Rome) productUpload() string {
	for _, e := range r.ClientExp {
		name, v, _ := strings.Cut(e, "=")
		if name != "up-cc" {
			continue
		}
		if v == "" {
			v = "bbrq"
		}
		return v + " (romecc, client switch up-cc)"
	}
	return "BBRv1 (the fork's, romeclient's default without up-cc)"
}

func (r Rome) romeCC() string {
	if r.RomeCC == "" {
		return "bbrq"
	}
	return r.RomeCC
}

// Config describes the row.
func (r Rome) Config() string {
	if r.Product {
		return r.productConfig()
	}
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
	if len(r.RelayExp) > 0 {
		extra += " Rome experiments (core/rome/exp), relay only (the lab client has none): -rome-exp " + strings.Join(r.RelayExp, ",") + "."
	}
	return fmt.Sprintf("Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier %s; %s; the client's own sender (uploads) is %s; key login, pinned certificate with server name, post-quantum key exchange required.%s Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.",
		carrier, mode, client, extra)
}

func (r Rome) productConfig() string {
	carrier := map[int]string{0: "自动 (0): carrier Q (HTTP/3) first, T (HTTP/2 over TLS over TCP) the fallback",
		1: "优先 TCP (1): carrier T first, Q the fallback", 2: "仅 HTTPS/3 (2): carrier Q only"}[r.transport()]
	turbo := "no turbo offered"
	if r.Turbo {
		rate := fmt.Sprintf("%d× the path's downlink rate", max(r.TurboScale, 1))
		if r.TurboMbps > 0 {
			rate = fmt.Sprintf("%d Mbit/s", r.TurboMbps)
		}
		turbo = "the relay offers turbo up to " + rate + ", which the product client never asks for (romeclient sends no ROME_CC): default mode all the same"
	}
	return fmt.Sprintf("Cuven Rome (ROME-v1), the product client: the app's mobile.Engine (StartRome) fed from a kernel TUN device at MTU 1280 (%s, a lab runner around the engine; client args [%s], env [%s]); relay cuven-wg-relay with -rome-users (fieldlab build), relay args [%s], env [%s]. SetTransportPreference %s. Rome experiments (core/rome/exp): relay -rome-exp [%s], client CUVEN_ROME_EXP [%s]. Download: the relay's Rome sender %s (-rome-quic-cc); upload: the engine's own sender (%s on carrier Q, the kernel's TCP on carrier T); %s. Key login, pinned certificate with server name, post-quantum key exchange required; the relay accepts 0-RTT ticket logins (-rome-0rtt)%s. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace, at %v.",
		romecore.Binary, strings.Join(r.ClientArgs, " "), strings.Join(append([]string{"QUIC_GO_DISABLE_GSO=true"}, r.ClientEnv...), " "),
		strings.Join(r.RelayArgs, " "), strings.Join(r.RelayEnv, " "), carrier, strings.Join(r.RelayExp, ","), strings.Join(r.ClientExp, ","), r.romeCC(), r.productUpload(), turbo,
		map[bool]string{true: "; a restarted client keeps its resumption state (tickets), as the app does in the keychain"}[r.ZeroRTT], romecore.InnerServer)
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

func start(b *speed.Bridge, ns, dir, label, binary string, env []string, args ...string) (*proc, error) {
	log, err := os.OpenFile(filepath.Join(dir, label+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	cmd := b.Command(ns, binary, args...)
	cmd.Env = append(cmd.Env, env...)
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
		turboMbps = r.turboMbps(b)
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
	if len(r.RelayExp) > 0 {
		relayArgs = append(relayArgs, "-rome-exp", strings.Join(r.RelayExp, ","))
	}
	relayArgs = append(relayArgs, r.RelayArgs...)
	server, err := start(b, b.ServerNS, dir, "relay", relay, r.RelayEnv, relayArgs...)
	if err != nil {
		return fail(err)
	}
	if !Listening(b, b.ServerNS, "udp", RelayPort) {
		server.stop()
		out, _ := os.ReadFile(f.RelayLog)
		return fail(fmt.Errorf("relay not ready: %s", out))
	}
	f.RelayPID = server.cmd.Process.Pid
	if r.Product {
		s, err := r.startProduct(b, f, func() {
			server.stop()
			if r.LogDir == "" {
				os.RemoveAll(dir)
			}
		})
		if err != nil {
			server.stop()
			return fail(err)
		}
		return s, nil
	}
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
		up := max(r.TurboScale, 1) * speed.UpMbps(b.Path)
		if r.TurboMbps > 0 {
			up = r.TurboMbps
		}
		clientArgs = append(clientArgs, "-turbo-up-mbps", fmt.Sprint(up))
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
		p, err := start(b, b.ClientNS, dir, "client", client, r.ClientEnv, clientArgs...)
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

// startProduct starts the product client against the running relay; stopRelay ends the row.
func (r Rome) startProduct(b *speed.Bridge, f Files, stopRelay func()) (speed.Session, error) {
	if err := romecore.SetupServer(b); err != nil && !strings.Contains(err.Error(), "File exists") { // a second row on one bridge
		return speed.Session{}, err
	}
	connect := func(err error) error {
		if errors.Is(err, romecore.ErrConnectFailed) { // the session did not come up across the path: the row's failure
			log, _ := os.ReadFile(filepath.Join(f.Dir, "romecore.log"))
			return speed.ConnectFailure(fmt.Errorf("%w: %s", err, lastLines(string(log), 3)))
		}
		return err
	}
	c := romecore.Client{Bin: r.Bin, Link: f.Link, Dir: f.Dir, Transport: r.transport(),
		Env: append([]string{"QUIC_GO_DISABLE_GSO=true"}, r.ClientEnv...), Args: r.ClientArgs, CarrierLog: speed.CarrierStateFile}
	if len(r.ClientExp) > 0 {
		c.Env = append(c.Env, "CUVEN_ROME_EXP="+strings.Join(r.ClientExp, ","))
	}
	if r.ZeroRTT {
		c.Args = append([]string{"-tickets", filepath.Join(f.Dir, "tickets.bin")}, c.Args...)
	}
	run, err := c.Start(b)
	if err != nil {
		return speed.Session{}, connect(err)
	}
	started := func() {
		f.ClientPID = run.PID()
		if r.Started != nil {
			r.Started(f)
		}
		if r.ProductStarted != nil {
			r.ProductStarted(run)
		}
	}
	started()
	s := run.Session()
	stop, restart := s.Stop, s.RestartClient
	s.Stop = func() { stop(); stopRelay() }
	s.RestartClient = func(beforeStart func()) (time.Duration, error) {
		d, err := restart(beforeStart)
		if err != nil {
			return 0, connect(err)
		}
		started()
		return d, nil
	}
	return s, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(len(lines)-n, 0):], " | ")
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
		// The product client (the app's engine, romecore): carrier Q first, and carrier T first.
		"romecore":   rome("romecore", Rome{Product: true}),
		"romecore-t": rome("romecore-t", Rome{Product: true, Carrier: "t"}),
		// Hysteria 2 as tlab configured it from its documentation: BBR without a stated bandwidth, Brutal with the
		// path's rate.
		"hysteria2-bbr":    speedrows.Rival{Protocol: configs.Hysteria2BBR, Bin: bin, LogDir: keep},
		"hysteria2-brutal": speedrows.Rival{Protocol: configs.Hysteria2Brutal, Bin: bin, LogDir: keep},
	}
}

// DefaultRows are the five rows of the throughput tables, in table order.
var DefaultRows = []string{"rome-newreno", "rome-bbr", "rome-turbo", "hysteria2-bbr", "hysteria2-brutal"}
