//go:build fieldlab && advlab && linux

package speed

import (
	"bufio"
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// Inner addresses: the tunnel's two ends. The origin listens on every address of the server namespace, so a
// tunnelled driver reaches it at InnerServer with no NAT, as kernel TCP on both ends.
var (
	InnerClient = netip.MustParseAddr("10.99.0.2")
	InnerServer = netip.MustParseAddr("10.99.0.1")
)

// wgConfig is the "wg" role: wireguard-go on a kernel TUN in its namespace.
type wgConfig struct {
	TUN              string
	MTU              int
	Addr, Peer       netip.Addr
	Private, PeerKey string // hex
	PSK              string // hex
	Listen           int
	Endpoint         string // the client's peer endpoint; empty on the server
}

func serveWG(spec string) error {
	var c wgConfig
	if err := json.Unmarshal([]byte(spec), &c); err != nil {
		return err
	}
	dev, err := tun.CreateTUN(c.TUN, c.MTU)
	if err != nil {
		return fmt.Errorf("create tun: %w", err)
	}
	// The client sends and receives without UDP GSO/GRO, as on iOS (fieldlab.NoOffloadBind); the server keeps
	// wireguard-go's default bind, as a Linux server would.
	var bind conn.Bind = conn.NewDefaultBind()
	if c.Endpoint != "" {
		bind = fieldlab.NewNoOffloadBind()
	}
	wg := device.NewDevice(dev, bind, device.NewLogger(device.LogLevelSilent, ""))
	ipc := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
		c.Private, c.Listen, c.PeerKey, c.PSK, c.Peer)
	if c.Endpoint != "" {
		ipc += "endpoint=" + c.Endpoint + "\n"
	}
	if err := wg.IpcSet(ipc); err != nil {
		return err
	}
	if err := wg.Up(); err != nil {
		return err
	}
	if err := address(c.TUN, c.MTU, c.Addr, c.Peer); err != nil {
		return err
	}
	fmt.Println("ready")
	<-wg.Wait()
	return nil
}

// address gives dev its address and a route to peer, in this namespace.
func address(dev string, mtu int, local, peer netip.Addr) error {
	for _, args := range [][]string{
		{"ip", "link", "set", dev, "mtu", fmt.Sprint(mtu), "up"},
		{"ip", "addr", "add", local.String() + "/32", "dev", dev},
		{"ip", "route", "add", peer.String() + "/32", "dev", dev},
	} {
		if err := run(args...); err != nil {
			return err
		}
	}
	return nil
}

// solomonConfig is the "solomon" role: the app's engine (mobile.Engine, as the iOS extension drives it) on a kernel
// TUN in the client namespace.
type solomonConfig struct {
	TUN                             string
	MTU                             int
	Addr, Peer                      netip.Addr
	Endpoint, ServerName, Pin       string
	Private, PeerKey, PSK, RelayKey string // base64
	Obfuscation, Transport          int64
	// TunnelCC is Engine.SetTunnelCC's mode (0: not called, the engine's default).
	TunnelCC int64 `json:",omitempty"`
	// HighSecurity and Shaping are StartWireGuard's highSecurity and shaping arguments (both off by default).
	HighSecurity bool  `json:",omitempty"`
	Shaping      int64 `json:",omitempty"`
	FairQueue    bool  // FQ-TUNNEL U (wg.EnableFairQueue)
	// LossTolerantCC, when set, is wg.LossTolerantCC for the client (TCP-TERM's upload controller); nil keeps the
	// build's default.
	LossTolerantCC *bool `json:",omitempty"`
	// Experiments, when set, is the 实验性功能 call the app makes at each start: mobile.ExperimentalSet(saved, "",
	// conditions), which turns on the rows' DefaultOn features (TCP 加速 among them) unless saved says "no-<id>".
	Experiments *solomonExperiments `json:",omitempty"`
	// StatsDir, when set (FIELDLAB_SPEED_STATS in the harness's environment), receives the client engine's Stats
	// every second as <StatsLabel>-<pid>.json: the controllers in effect (TunnelCCDownload "none" where the relay
	// withdrew the grant, e.g. an early session) and LOSSY-1's counters, for the run's record.
	StatsDir   string `json:",omitempty"`
	StatsLabel string `json:",omitempty"`
}

// dumpStats writes e's Stats to dir every second until the process ends.
func dumpStats(e *mobile.Engine, dir, label string) {
	name := filepath.Join(dir, fmt.Sprintf("%s-%d.json", strings.NewReplacer("/", "_", " ", "_").Replace(label), os.Getpid()))
	started := time.Now()
	for {
		time.Sleep(time.Second)
		b, err := json.Marshal(struct {
			Started, At time.Time
			Stats       *mobile.Stats
		}{started, time.Now(), e.Stats()})
		if err == nil {
			_ = os.WriteFile(name+".tmp", b, 0o644)
			_ = os.Rename(name+".tmp", name)
		}
	}
}

type solomonExperiments struct{ Saved, Conditions string }

func serveSolomon(spec string) error {
	var c solomonConfig
	if err := json.Unmarshal([]byte(spec), &c); err != nil {
		return err
	}
	dev, err := openTUN(c.TUN)
	if err != nil {
		return err
	}
	if err := address(c.TUN, c.MTU, c.Addr, c.Peer); err != nil {
		return err
	}
	wg.EnableFairQueue(c.FairQueue)
	// Track switches an A/B row turns on through its Env (CUVEN_FIELDLAB_UDP_ROWS): 隧道丢包修复 and quic-go patch
	// 28's ACK decimation.
	if os.Getenv("CUVEN_LOSSREPAIR") == "1" {
		wg.EnableLossRepair(true)
	}
	switch os.Getenv("CUVEN_R18_RC") { // R18 robustness: reliable carriage (wg/reliable.go)
	case "1":
		wg.SetReliableCarriage(true)
	case "force":
		wg.LabForceReliableCarriage()
	case "ord":
		wg.SetOrderedRepair(true)
	}
	if p := os.Getenv("CUVEN_R18_DEBUG"); p != "" { // a lab aid: one line per second per carrier
		wg.LabReliableDebug(p)
	}
	if n, err := strconv.Atoi(os.Getenv("CUVEN_R18_MIN")); err == nil { // lab: 0 orders every Data message
		cuventransport.SetReliableMin(n)
	}
	if n, err := strconv.Atoi(os.Getenv("CUVEN_R18_AQM")); err == nil { // lab: the reliable sender's CoDel RTT scale
		cuventransport.SetReliableAQMScale(n)
	}
	if os.Getenv("CUVEN_R18_LTCC") == "1" { // control arm: the loss-tolerant upload controller alone
		wg.LabLossTolerantUplink(true)
	}
	if os.Getenv("CUVEN_QUIC_ACKDEC") == "1" {
		wg.SetQUICAckDecimation(true)
	}
	labThrottle()  // R18 udp-throttle: CUVEN_R18_THROTTLE_ARM, _FAST and _TRACE (throttle.go)
	labTCPStripe() // R18 tcp-stripe: CUVEN_TCP_STRIPE and its tuning (stripe_lab.go)
	labIPBlock()   // R18 ipblock: CUVEN_BLOCK_HOP, _TERM_WATCH, _SILENCE_PROBE, _FAST_STALL (ipblock.go)
	if c.LossTolerantCC != nil {
		wg.LossTolerantCC(*c.LossTolerantCC)
	}
	if x := c.Experiments; x != nil {
		fmt.Fprintf(os.Stderr, "fieldlab solomon: experiments on: %s\n", mobile.ExperimentalSet(x.Saved, "", x.Conditions))
	}
	e := mobile.NewEngine()
	if err := e.SetObfuscationLevel(c.Obfuscation); err != nil {
		return err
	}
	if err := e.SetTransportPreference(c.Transport); err != nil {
		return err
	}
	if c.TunnelCC != 0 {
		if err := e.SetTunnelCC(c.TunnelCC); err != nil {
			return fmt.Errorf("harness configuration: tunnel CC: %w", err)
		}
	}
	if err := c.validate(); err != nil {
		return fmt.Errorf("harness configuration: %w", err)
	}
	if err := handoverBefore(e); err != nil { // handover.go: a handover row's first path and switches
		return fmt.Errorf("harness configuration: %w", err)
	}
	if err := e.StartWireGuard(c.Endpoint, c.Private, c.PeerKey, c.PSK, c.RelayKey, int64(c.MTU), false, c.HighSecurity, true,
		c.ServerName, c.Pin, c.Shaping); err != nil {
		if engineValidation(err) {
			return fmt.Errorf("harness configuration: start: %w", err)
		}
		// Past validation, StartWireGuard fails only dialling or in the handshake: the protocol did not connect.
		return connectFailed{fmt.Errorf("start: %w", err)}
	}
	handoverControl(e)
	fmt.Println("ready")
	if c.StatsDir != "" {
		go dumpStats(e, c.StatsDir, c.StatsLabel)
	}
	go logCarrierState(e) // speed/carrierstate.go: the carrier, 0-RTT and granted controller per run
	errs := make(chan error, 2)
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				errs <- err
				return
			}
			batch := binary.BigEndian.AppendUint16(make([]byte, 0, n+2), uint16(n))
			if err := e.WriteBatch(append(batch, buf[:n]...)); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		for {
			batch, err := e.ReadBatch()
			if err != nil {
				errs <- err
				return
			}
			for len(batch) >= 2 {
				n := int(binary.BigEndian.Uint16(batch))
				if len(batch) < 2+n {
					break
				}
				_, _ = dev.Write(batch[2 : 2+n])
				batch = batch[2+n:]
			}
		}
	}()
	return <-errs
}

// validate checks what StartWireGuard validates before it dials (keys, pin, MTU), so a harness misconfiguration is
// never charged to the protocol as a connect failure (R5).
func (c solomonConfig) validate() error {
	for name, k := range map[string]string{"private key": c.Private, "peer key": c.PeerKey, "PSK": c.PSK, "relay key": c.RelayKey} {
		if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != 32 {
			return fmt.Errorf("%s is not 32 bytes of base64", name)
		}
	}
	if b, err := hex.DecodeString(c.Pin); err != nil || len(b) != 32 {
		return fmt.Errorf("certificate pin %q is not a SHA-256 in hex", c.Pin)
	}
	if c.MTU < 1280 || c.MTU > 9000 {
		return fmt.Errorf("MTU %d out of the engine's range", c.MTU)
	}
	if _, err := netip.ParseAddrPort(c.Endpoint); err != nil {
		// A host name (a relay with several addresses, ipblock.go) passes when it has a host and a port.
		if host, port, herr := net.SplitHostPort(c.Endpoint); herr != nil || host == "" || port == "" || strings.ContainsAny(host, ":/ ") {
			return fmt.Errorf("endpoint: %w", err)
		}
	}
	return nil
}

// engineValidation reports whether err is one of the engine's own validation errors (mobile/engine.go), which it
// returns before dialling.
func engineValidation(err error) bool {
	for _, s := range []string{"certificate pin must be", "tunnel MTU must be", "unknown traffic shaping mode",
		"experimental traffic shaper", "packet engine has already been used"} {
		if strings.Contains(err.Error(), s) {
			return true
		}
	}
	return false
}

// openTUN creates a TUN device in this namespace (IFF_TUN | IFF_NO_PI) and returns it as a file.
func openTUN(name string) (*os.File, error) {
	return tunFile(name)
}

// keyPair is a WireGuard key pair.
type keyPair struct{ private, public []byte }

func newKeyPair() keyPair {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return keyPair{private: k.Bytes(), public: k.PublicKey().Bytes()}
}

func random32() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// startRole runs the test binary as role in ns with spec, and waits for its "ready" line.
func startRole(b *Bridge, ns, role, spec string, wait time.Duration, env ...string) (stop func(), err error) {
	cmd := b.Command(ns, self())
	cmd.Env = append(append(CleanEnv(), env...), roleEnv+"="+role, "FIELDLAB_SPEED_SPEC="+spec)
	if role == "solomon" {
		// The app's client sends without UDP GSO, as on iOS (quic-go uses no GRO).
		cmd.Env = append(cmd.Env, "QUIC_GO_DISABLE_GSO=true")
	}
	return startReady(cmd, wait)
}

// NotReadyError is a process that was still running but not ready by its deadline. For a client that dials across
// the emulated path (Solomon's engine waits for its handshake before ready), it is the protocol failing to connect,
// not the harness.
type NotReadyError struct {
	What   string
	Wait   time.Duration
	Stderr string
}

func (e *NotReadyError) Error() string {
	return fmt.Sprintf("%s still running but not ready after %v: %s", e.What, e.Wait, strings.TrimSpace(e.Stderr))
}

// clientErr classifies an error starting a row's client: not ready in time is a ConnectError (the protocol did not
// connect across the path); anything else (the process exited, could not start) stays a local failure.
func clientErr(err error) error {
	var nr *NotReadyError
	if errors.As(err, &nr) {
		return ConnectError{err}
	}
	return err
}

// startReady starts cmd and waits until it prints a line "ready" (or, for tools that do not, until wait passes
// with the process alive when wait is negative).
func startReady(cmd *exec.Cmd, wait time.Duration) (stop func(), err error) {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr lockedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	stop = func() {
		_ = cmd.Process.Kill()
		<-exited
	}
	ready := make(chan struct{})
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			if strings.TrimSpace(s.Text()) == "ready" {
				close(ready)
				break
			}
		}
		for s.Scan() {
		}
	}()
	select {
	case <-ready:
		return stop, nil
	case <-exited:
		err := fmt.Errorf("%s exited: %s", filepath.Base(cmd.Args[len(cmd.Args)-1]), stderr.String())
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == exitConnectFailed {
			return nil, ConnectError{err}
		}
		return nil, err
	case <-time.After(wait):
		stop()
		return nil, &NotReadyError{What: filepath.Base(cmd.Args[len(cmd.Args)-1]), Wait: wait, Stderr: stderr.String()}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < 64<<10 {
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// BareWireGuard is wireguard-go on both ends (the vendored golang.zx2c4.com/wireguard), on kernel TUN devices, with
// wg-quick's default MTU of 1420. No kernel WireGuard exists in the lab containers.
type BareWireGuard struct {
	// MTU is the tunnel MTU; 0 is wg-quick's default 1420. 1280 is a control row at Solomon's MTU, so a goodput gap
	// can be told apart from the per-packet cost of the smaller MTU.
	MTU int
}

func (w BareWireGuard) mtu() int { return cmp.Or(w.MTU, 1420) }

func (w BareWireGuard) Name() string {
	if w.mtu() == 1420 {
		return "WireGuard (wireguard-go)"
	}
	return fmt.Sprintf("WireGuard (wireguard-go), MTU %d control", w.mtu())
}

func (w BareWireGuard) Config() string {
	if w.mtu() != 1420 {
		return fmt.Sprintf("as the WireGuard row, at MTU %d (Solomon's app MTU), as a control", w.mtu())
	}
	return "wireguard-go " + wireguardVersion() + ", MTU 1420 (wg-quick default), PSK, no keepalive; client without " +
		"UDP GSO/GRO, as on iOS (fieldlab.NoOffloadBind); kernel TCP inside"
}

func (BareWireGuard) Version() string { return "wireguard-go " + wireguardVersion() }

func (BareWireGuard) Crossing(sender, _ string) string {
	return "the inner TCP's " + sender + " (WireGuard adds no controller)"
}

func (w BareWireGuard) Start(b *Bridge) (Session, error) {
	client, server := newKeyPair(), newKeyPair()
	psk := hex.EncodeToString(random32())
	serverSpec, _ := json.Marshal(wgConfig{TUN: "wgs", MTU: w.mtu(), Addr: InnerServer, Peer: InnerClient,
		Private: hex.EncodeToString(server.private), PeerKey: hex.EncodeToString(client.public), PSK: psk, Listen: 51820})
	stopServer, err := startRole(b, b.ServerNS, "wg", string(serverSpec), 10*time.Second)
	if err != nil {
		return Session{}, err
	}
	clientSpec, _ := json.Marshal(wgConfig{TUN: "wgc", MTU: w.mtu(), Addr: InnerClient, Peer: InnerServer,
		Private: hex.EncodeToString(client.private), PeerKey: hex.EncodeToString(server.public), PSK: psk,
		Endpoint: netip.AddrPortFrom(ServerAddr, 51820).String()})
	client0 := clientRestarter(func() (func(), error) { return startRole(b, b.ClientNS, "wg", string(clientSpec), 10*time.Second) }, false)
	if _, err := client0.restart(nil); err != nil {
		stopServer()
		return Session{}, err
	}
	return Session{Target: InnerServer, Stop: func() { client0.stop(); stopServer() }, RestartClient: client0.restart, Via: InnerClient}, nil
}

// Solomon is the app's engine against cuven-wg-relay, which forwards to a WireGuard server (wireguard-go on a kernel
// TUN, standing in for the VPS's kernel WireGuard). Carrier picks the transport preference: "https3" (仅 HTTPS/3) or
// "tcp" (优先 TCP). Obfuscation is the app's default, 平衡 (1); MTU the app's 1280.
type Solomon struct {
	Carrier string
	// Relay is the built cuven-wg-relay binary.
	Relay string
	// RelayArgs are extra relay flags (e.g. -split-envelopes), appended after the defaults and named in Config.
	RelayArgs []string
	// FairQueue turns on the client's upstream fair queue (实验性 公平排队, FQ-TUNNEL U).
	FairQueue bool
	// Mode, when set, replaces Carrier's fixed settings with one of the app's modes (the competitive matrix's
	// "each default" rows); nil keeps the rows above exactly as they were.
	Mode *SolomonMode
	// Endpoint and Listen, when set, replace the client's relay endpoint (a host:port whose name the client
	// namespace resolves, for a relay with several addresses) and the relay's -listen address (ipblock.go). Empty:
	// ServerAddr:443 for both, as before.
	Endpoint, Listen string
	// SecondListen, when set, starts a second relay process (same certificate and keys) on that address.
	SecondListen string
}

// SolomonMode is one app mode as the engine sees it.
type SolomonMode struct {
	// Label names the row ("Solomon <Label>").
	Label string
	// Obfuscation is SetObfuscationLevel (0 off, 1 平衡, 2 强); Transport SetTransportPreference (0 自动, 1 优先 TCP,
	// 2 仅 HTTPS/3); TunnelCC SetTunnelCC (0: not called).
	Obfuscation, Transport, TunnelCC int64
	// HighSecurity and Shaping are StartWireGuard's arguments of those names (高安全模式; 流量整形).
	HighSecurity bool
	Shaping      int64
	// FairQueue is the client's upstream fair queue (FQ-TUNNEL U).
	FairQueue bool
	// LossTolerantCC, when set, is the client's wg.LossTolerantCC (TCP-TERM's upload controller); nil: the build's
	// default.
	LossTolerantCC *bool
	// AppExperiments makes the client call mobile.ExperimentalSet as the app does at each start (its DefaultOn
	// features on; TCP 加速 needs the relay's -tcp-termination too), with ExperimentsSaved as the saved list (e.g.
	// "no-tcp-term"). Off: the engine runs without the app's 实验性功能 call, as every row did before.
	AppExperiments   bool
	ExperimentsSaved string
	// Reference marks the matrix's reference row.
	Reference bool
	// Note is quoted in Config (what the mode stands for).
	Note string
	// RelayArgs are extra cuven-wg-relay flags for this row; Env extra KEY=VALUE variables for its client engine and
	// its relay (a track's switch, so the final pass can A/B every item).
	RelayArgs, Env []string
}

func (s Solomon) Name() string {
	if s.Mode != nil {
		return "Solomon " + s.Mode.Label
	}
	name := "Solomon " + map[string]string{"https3": "HTTPS/3", "tcp": "TCP carrier"}[s.Carrier]
	if s.FairQueue {
		name += ", 公平排队"
	}
	return name
}
func (s Solomon) Config() string {
	if m := s.Mode; m != nil {
		return fmt.Sprintf("%s: engine SetObfuscationLevel(%d), SetTransportPreference(%d), SetTunnelCC(%d), highSecurity %t, shaping %d, fair queue %t, client loss-tolerant CC %s, env [%s], MTU 1280; relay: cuven-wg-relay -https3 %s → wireguard-go",
			m.Note, m.Obfuscation, m.Transport, m.TunnelCC, m.HighSecurity, m.Shaping, m.FairQueue, boolOr(m.LossTolerantCC, "build default"), strings.Join(m.Env, " "),
			strings.Join(append(append([]string{}, s.RelayArgs...), m.RelayArgs...), " "))
	}
	pref := map[string]string{"https3": "仅 HTTPS/3 (2)", "tcp": "优先 TCP (1)"}[s.Carrier]
	extra := ""
	if len(s.RelayArgs) > 0 {
		extra = " " + strings.Join(s.RelayArgs, " ")
	}
	return "app defaults (标准, 流量混淆 平衡, MTU 1280), 传输方式 " + pref +
		"; relay: cuven-wg-relay -https3" + extra + " (installer defaults: NewReno, TCP carrier on, cover level ≤ 2) → wireguard-go"
}

// Version is the checkout the engine and the relay are built from.
func (Solomon) Version() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "this checkout"
	}
	return "this checkout (" + strings.TrimSpace(string(out)) + ")"
}

// Reference marks Solomon HTTPS/3 as the cell's reference row.
func (s Solomon) Reference() bool {
	if s.Mode != nil {
		return s.Mode.Reference
	}
	return s.Carrier == "https3" && !s.FairQueue
}

func (s Solomon) Crossing(sender, nsDefault string) string {
	if s.Mode != nil {
		return "the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's " + sender
	}
	if s.Carrier == "tcp" {
		return "the outer TCP (upload: the client's namespace default " + nsDefault +
			"; download: BBR, which the relay sets on its TCP sockets) over the inner TCP's " + sender
	}
	return "the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's " + sender
}

func (s Solomon) Start(b *Bridge) (Session, error) {
	dir, err := os.MkdirTemp("", "fieldlab-relay")
	if err != nil {
		return Session{}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	cert, key, keys := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "keys")
	out, err := exec.Command(s.Relay, "-generate-cert", "-tls-cert", cert, "-tls-key", key, "-cert-ip", ServerAddr.String()).Output()
	if err != nil {
		cleanup()
		return Session{}, fmt.Errorf("generate cert: %v", err)
	}
	pin := strings.TrimSpace(lastLine(string(out)))
	relayKey := random32()
	if err := os.WriteFile(keys, []byte(base64.StdEncoding.EncodeToString(relayKey)+"\n"), 0o600); err != nil {
		cleanup()
		return Session{}, err
	}
	client, server := newKeyPair(), newKeyPair()
	psk := random32()
	serverSpec, _ := json.Marshal(wgConfig{TUN: "wgs", MTU: 1420, Addr: InnerServer, Peer: InnerClient,
		Private: hex.EncodeToString(server.private), PeerKey: hex.EncodeToString(client.public),
		PSK: hex.EncodeToString(psk), Listen: 51820})
	stopWG, err := startRole(b, b.ServerNS, "wg", string(serverSpec), 10*time.Second)
	if err != nil {
		cleanup()
		return Session{}, err
	}
	args := append([]string{"-https3", "-listen", cmp.Or(s.Listen, netip.AddrPortFrom(ServerAddr, 443).String()),
		"-upstream", "127.0.0.1:51820", "-tls-cert", cert, "-tls-key", key, "-key-file", keys}, s.RelayArgs...)
	var extraEnv []string
	if m := s.Mode; m != nil {
		args, extraEnv = append(args, m.RelayArgs...), m.Env
	}
	relay := b.Command(b.ServerNS, s.Relay, args...)
	if len(extraEnv) > 0 {
		relay.Env = append(CleanEnv(), extraEnv...)
	}
	if s.Mode != nil && s.Mode.AppExperiments {
		// The origin listens in the relay's own namespace, which TCP-TERM's egress table refuses (lab build only).
		if relay.Env == nil {
			relay.Env = CleanEnv()
		}
		relay.Env = append(relay.Env, "CUVEN_LAB_EGRESS_ALLOW="+netip.PrefixFrom(InnerServer, InnerServer.BitLen()).String()+","+
			netip.PrefixFrom(ServerAddr, ServerAddr.BitLen()).String())
	}
	stopRelay, err := startAfter(relay, time.Second)
	if err != nil {
		stopWG()
		cleanup()
		return Session{}, err
	}
	if s.SecondListen != "" {
		// A second relay process with the same keys on another address: two relays, not two addresses of one.
		args2 := append([]string(nil), args...)
		args2[2] = s.SecondListen // args is -https3 -listen <address> ...
		relay2 := b.Command(b.ServerNS, s.Relay, args2...)
		relay2.Env = relay.Env
		stop2, err := startAfter(relay2, time.Second)
		if err != nil {
			stopRelay()
			stopWG()
			cleanup()
			return Session{}, err
		}
		first := stopRelay
		stopRelay = func() { stop2(); first() }
	}
	b64 := base64.StdEncoding.EncodeToString
	conf := solomonConfig{TUN: "slc", MTU: 1280, Addr: InnerClient, Peer: InnerServer,
		Endpoint: cmp.Or(s.Endpoint, netip.AddrPortFrom(ServerAddr, 443).String()), ServerName: ServerAddr.String(), Pin: pin,
		Private: b64(client.private), PeerKey: b64(server.public), PSK: b64(psk), RelayKey: b64(relayKey),
		Obfuscation: 1, Transport: map[string]int64{"https3": 2, "tcp": 1}[s.Carrier], FairQueue: s.FairQueue,
		StatsDir: os.Getenv("FIELDLAB_SPEED_STATS"), StatsLabel: s.Name()}
	if m := s.Mode; m != nil {
		conf.Obfuscation, conf.Transport, conf.TunnelCC = m.Obfuscation, m.Transport, m.TunnelCC
		conf.HighSecurity, conf.Shaping, conf.FairQueue = m.HighSecurity, m.Shaping, m.FairQueue
		conf.LossTolerantCC = m.LossTolerantCC
		if m.AppExperiments {
			cond := "cuven,https3"
			if m.HighSecurity {
				cond += ",high"
			}
			conf.Experiments = &solomonExperiments{Saved: m.ExperimentsSaved, Conditions: cond}
		}
	}
	spec, _ := json.Marshal(conf)
	client0 := clientRestarter(func() (func(), error) {
		return startRole(b, b.ClientNS, "solomon", string(spec), 30*time.Second, extraEnv...)
	}, true)
	if _, err := client0.restart(nil); err != nil {
		stopRelay()
		stopWG()
		cleanup()
		return Session{}, err
	}
	sess := Session{Target: InnerServer, Stop: func() { client0.stop(); stopRelay(); stopWG(); cleanup() },
		RestartClient: client0.restart, Via: InnerClient}
	if s.Mode != nil && s.Mode.AppExperiments {
		// TCP 加速: the relay dials the origin itself, from an address of the server namespace.
		sess.ViaAlso = []netip.Addr{InnerServer, ServerAddr}
	}
	return sess, nil
}

// startAfter starts cmd and returns once it has run for settle without exiting (for tools that print no "ready").
func startAfter(cmd *exec.Cmd, settle time.Duration) (stop func(), err error) {
	var stderr lockedBuffer
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	select {
	case <-exited:
		return nil, fmt.Errorf("%s exited: %s", cmd.Args, stderr.String())
	case <-time.After(settle):
	}
	return func() { _ = cmd.Process.Kill(); <-exited }, nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// BuildRelay builds cmd/cuven-wg-relay from this checkout into dir.
func BuildRelay(dir string) (string, error) {
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", err
	}
	root := filepath.Dir(strings.TrimSpace(string(gomod)))
	out := filepath.Join(dir, "cuven-wg-relay")
	// -tags fieldlab adds only the lab's TCP-TERM egress exemption (lab_egress_fieldlab.go, CUVEN_LAB_EGRESS_ALLOW).
	build := exec.Command("go", "build", "-tags", "fieldlab", "-o", out, "./cmd/cuven-wg-relay")
	build.Dir = root
	if msg, err := build.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build relay: %v: %s", err, msg)
	}
	return out, nil
}

// wireguardVersion is the vendored wireguard-go module version, from vendor/modules.txt.
func wireguardVersion() string {
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "(vendored)"
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(strings.TrimSpace(string(gomod))), "vendor", "modules.txt"))
	if err != nil {
		return "(vendored)"
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[0] == "#" && f[1] == "golang.zx2c4.com/wireguard" {
			return f[2]
		}
	}
	return "(vendored)"
}

// restarter runs one client process at a time. waitsOnPath is whether the client's "ready" waits for the path
// (Solomon's engine handshakes first; wireguard-go is ready when its device is up): only then is a client not ready by
// its deadline the protocol failing to connect.
type restarter struct {
	start       func() (func(), error)
	current     func()
	waitsOnPath bool
}

func clientRestarter(start func() (func(), error), waitsOnPath bool) *restarter {
	return &restarter{start: start, waitsOnPath: waitsOnPath}
}

// restart stops the running client, if any, calls beforeStart, and starts a fresh one; it returns the time from
// launch to ready.
func (r *restarter) restart(beforeStart func()) (time.Duration, error) {
	r.stop()
	if beforeStart != nil {
		beforeStart()
	}
	launched := time.Now()
	stop, err := r.start()
	if err != nil {
		if r.waitsOnPath {
			return 0, clientErr(err)
		}
		return 0, err
	}
	r.current = stop
	return time.Since(launched), nil
}

func (r *restarter) stop() {
	if r.current != nil {
		r.current()
		r.current = nil
	}
}

// boolOr renders an optional switch.
func boolOr(b *bool, unset string) string {
	if b == nil {
		return unset
	}
	return fmt.Sprint(*b)
}
