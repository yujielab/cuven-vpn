//go:build fieldlab && advlab && linux

// Package speedrows runs the competitor configurations (core/internal/fieldlab/configs) as rows of dns's speed
// cells (core/internal/fieldlab/speed): each Rival brings its server up in the bridge's server namespace and its
// client in the client namespace, exactly as configs.Render describes, and hands the cells its SOCKS5 proxy or its
// tunnel address.
package speedrows

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// Rival is one competitor row.
type Rival struct {
	Protocol configs.Protocol
	// Bin is the directory of the competitor binaries (by their versions.txt names).
	Bin string
	// Scale multiplies the line rate Hysteria 2 with Brutal states (1: the emulated path rate, best case for Brutal;
	// 2: shape's over-estimated row). 0 means 1.
	Scale int
	// LogDir, when set, keeps each run's render and process output.
	LogDir string
	// Lab, when set, adjusts the rendered lab before Render (the limits cells' Hysteria 2 controls).
	Lab func(*configs.Lab)
}

func (r Rival) Name() string {
	if r.Scale > 1 {
		return fmt.Sprintf("%s ×%d rate", r.Protocol, r.Scale)
	}
	return string(r.Protocol)
}

// Config is the row's label and the documentation it follows.
func (r Rival) Config() string {
	lab := configs.DefaultLab(os.TempDir())
	lab.UpMbps, lab.DownMbps = 20*max(r.Scale, 1), 20*max(r.Scale, 1) // the label's example: a 20 Mbit/s path
	dir, err := os.MkdirTemp("", "rival-config-")
	if err != nil {
		return string(r.Protocol)
	}
	defer os.RemoveAll(dir)
	lab.Dir = dir
	s, err := configs.Render(r.Protocol, lab)
	if err != nil {
		return string(r.Protocol) + ": " + err.Error()
	}
	var docs []string
	for _, d := range s.Docs {
		docs = append(docs, fmt.Sprintf("%s (%s): %s", d.URL, d.Version, d.Recommends))
	}
	return s.Label + ". " + strings.Join(docs, " ") + " Lab: " + strings.Join(s.Notes, " ")
}

// proc is one running process of a rival.
type proc struct {
	cmd *exec.Cmd
	log *os.File
}

func (p *proc) stop() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	p.cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		p.cmd.Process.Kill()
		<-done
	}
	p.log.Close()
}

// env is a lab process's whole environment: no proxy setting of the host reaches it.
func env(home string, extra []string) []string {
	return append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}, extra...)
}

// resolve is configs.Resolve: a pinned binary missing from Bin fails the run (no fallback to PATH).
func (r Rival) resolve(name string) string {
	p, err := configs.Resolve(r.Bin, name)
	if err != nil {
		return filepath.Join(r.Bin, name) // does not exist: the command fails
	}
	return p
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// side runs one Side in ns: Pre, the daemon, the wait for Ready, then Setup.
func (r Rival) side(b *speed.Bridge, ns, label, dir string, s configs.Side) (*proc, error) {
	run := func(c configs.Command) error {
		cmd := b.Command(ns, r.resolve(c.Binary), c.Args...)
		cmd.Env = env(dir, c.Env)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s %s %v: %v: %s", label, c.Binary, c.Args, err, out)
		}
		return nil
	}
	for _, c := range s.Pre {
		if err := run(c); err != nil {
			return nil, err
		}
	}
	log, err := os.Create(filepath.Join(dir, label+".log"))
	if err != nil {
		return nil, err
	}
	cmd := b.Command(ns, r.resolve(s.Daemon.Binary), s.Daemon.Args...)
	cmd.Env = env(dir, s.Daemon.Env)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	p := &proc{cmd: cmd, log: log}
	if !ready(b, ns, s.Ready) {
		p.stop()
		out, _ := os.ReadFile(filepath.Join(dir, label+".log"))
		return nil, fmt.Errorf("%s not ready (%s): %s", label, s.Ready, out)
	}
	for _, c := range s.Setup {
		if err := run(c); err != nil {
			p.stop()
			return nil, err
		}
	}
	return p, nil
}

func ready(b *speed.Bridge, ns, ready string) bool {
	kind, arg, _ := strings.Cut(ready, ":")
	for range 200 {
		switch kind {
		case "file":
			if fileExists(arg) {
				return true
			}
		case "udp", "tcp":
			flag := map[string]string{"udp": "-Hlnu", "tcp": "-Hlnt"}[kind]
			if out, _ := b.Command(ns, "ss", flag, "sport = :"+arg).Output(); len(bytes.TrimSpace(out)) > 0 {
				return true
			}
		default:
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// Start renders the rival for the bridge's addresses and brings it up.
func (r Rival) Start(b *speed.Bridge) (speed.Session, error) {
	dir := r.LogDir
	var err error
	if dir == "" {
		if dir, err = os.MkdirTemp("", "rival-"); err != nil {
			return speed.Session{}, err
		}
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		return speed.Session{}, err
	}
	lab := configs.DefaultLab(dir)
	lab.ServerIP, lab.ClientIP = speed.ServerAddr.String(), speed.ClientAddr.String()
	scale := max(r.Scale, 1)
	lab.UpMbps, lab.DownMbps = scale*b.Path.UpMbps(), scale*b.Path.DownMbps()
	if r.Lab != nil {
		r.Lab(&lab)
	}
	setup, err := configs.Render(r.Protocol, lab)
	if err != nil {
		return speed.Session{}, err
	}
	server, err := r.side(b, b.ServerNS, "server", dir, setup.Server)
	if err != nil {
		return speed.Session{}, err
	}
	client, err := r.side(b, b.ClientNS, "client", dir, setup.Client)
	if err != nil {
		server.stop()
		return speed.Session{}, err
	}
	// The origin listens on every address of the server namespace: a proxy's server dials it at the server's own
	// address; the WireGuard family reaches it at the server's tunnel address.
	target := speed.ServerAddr
	if setup.Access.SOCKS == "" {
		target = netip.MustParseAddr(lab.TunnelServerIP)
	}
	// The origin sees a proxy's requests from the server's own address, the WireGuard family's from the client's
	// tunnel address (the harness checks it before measuring).
	via := speed.ServerAddr
	if setup.Access.SOCKS == "" {
		via = netip.MustParseAddr(lab.TunnelClientIP)
	}
	s := speed.Session{Proxy: setup.Access.SOCKS, Target: target, Via: via}
	s.Stop = func() {
		client.stop()
		server.stop()
		if r.LogDir == "" {
			os.RemoveAll(dir)
		}
	}
	s.RestartClient = func(beforeStart func()) (time.Duration, error) {
		client.stop()
		if beforeStart != nil {
			beforeStart()
		}
		start := time.Now()
		c, err := r.side(b, b.ClientNS, "client", dir, setup.Client)
		if err != nil {
			return 0, err
		}
		client = c
		return time.Since(start), nil
	}
	return s, nil
}

var errNoBinary = errors.New("speedrows: binary missing")

// Available reports whether the rival's binaries are in bin (naive's release asset may be missing).
func Available(p configs.Protocol, bin string) error {
	need := map[configs.Protocol][]string{
		configs.WireGuard: {"wireguard"}, configs.AmneziaWG: {"amneziawg-go", "awg"},
		configs.Hysteria2Brutal: {"hysteria"}, configs.Hysteria2BBR: {"hysteria"},
		configs.TUIC: {"sing-box"}, configs.Trojan: {"sing-box"}, configs.Shadowsocks2022: {"sing-box"},
		configs.VLESSReality: {"xray"}, configs.Naive: {"naive", "caddy-naive"},
	}[p]
	for _, n := range need {
		if !fileExists(filepath.Join(bin, n)) {
			return fmt.Errorf("%w: %s", errNoBinary, n)
		}
	}
	return nil
}
