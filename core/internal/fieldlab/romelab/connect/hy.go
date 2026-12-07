//go:build fieldlab && advlab && linux

// Package connect is package B of the Rome-against-Hysteria 2 measurement (docs/roadmap/handoff/rome-fieldlab.md
// §4.B): the stock connect cells over the Rome rows, Hysteria 2 and a Hysteria 2 row with the client's fastOpen,
// the figures as multiples of the path's round trip time, and a per-run check of the 0-RTT row from the lab
// client's event log.
package connect

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// HyFastOpen is Hysteria 2 exactly as tlab's hysteria2-bbr row (configs.Hysteria2BBR), with one more line in the
// client's configuration: fastOpen: true. Without it the client answers a SOCKS5 CONNECT only after the server has
// connected to the target; with it the client answers at once, as Rome's lab client does.
type HyFastOpen struct {
	Bin    string
	LogDir string
}

func (HyFastOpen) Name() string { return "hysteria2-bbr-fastopen" }

func (HyFastOpen) Config() string {
	return "Hysteria 2 as the hysteria2-bbr row (the same rendered server and client files), plus `fastOpen: true` in the client's configuration " +
		"(https://v2.hysteria.network/docs/advanced/Full-Client-Config/#fast-open: the client accepts a connection without waiting for the server's answer; off by default)."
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

// side runs one daemon as speedrows.Rival does: a clean environment, then a 50 ms poll until its port listens.
func (h HyFastOpen) side(b *speed.Bridge, ns, label, dir string, s configs.Side) (*proc, error) {
	bin, err := configs.Resolve(h.Bin, s.Daemon.Binary)
	if err != nil {
		return nil, err
	}
	log, err := os.OpenFile(filepath.Join(dir, label+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	cmd := b.Command(ns, bin, s.Daemon.Args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, s.Daemon.Env...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	p := &proc{cmd: cmd, log: log}
	kind, port, _ := strings.Cut(s.Ready, ":")
	flag := map[string]string{"udp": "-Hlnu", "tcp": "-Hlnt"}[kind]
	for range 200 {
		if out, _ := b.Command(ns, "ss", flag, "sport = :"+port).Output(); len(bytes.TrimSpace(out)) > 0 {
			return p, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.stop()
	out, _ := os.ReadFile(filepath.Join(dir, label+".log"))
	return nil, fmt.Errorf("%s not ready (%s): %s", label, s.Ready, out)
}

func (h HyFastOpen) Start(b *speed.Bridge) (speed.Session, error) {
	var dir string
	var err error
	if h.LogDir != "" {
		dir = filepath.Join(h.LogDir, h.Name(), fmt.Sprint(time.Now().UnixNano()))
		err = os.MkdirAll(dir, 0o755)
	} else {
		dir, err = os.MkdirTemp("", "hyfo-")
	}
	if err != nil {
		return speed.Session{}, err
	}
	clean := func() {
		if h.LogDir == "" {
			os.RemoveAll(dir)
		}
	}
	lab := configs.DefaultLab(dir)
	lab.ServerIP, lab.ClientIP = speed.ServerAddr.String(), speed.ClientAddr.String()
	lab.UpMbps, lab.DownMbps = speed.UpMbps(b.Path), speed.DownMbps(b.Path)
	setup, err := configs.Render(configs.Hysteria2BBR, lab)
	if err != nil {
		clean()
		return speed.Session{}, err
	}
	// The client's configuration file is the argument after -c.
	conf := setup.Client.Daemon.Args[len(setup.Client.Daemon.Args)-1]
	f, err := os.OpenFile(conf, os.O_APPEND|os.O_WRONLY, 0)
	if err == nil {
		_, err = f.WriteString("fastOpen: true\n")
		f.Close()
	}
	if err != nil {
		clean()
		return speed.Session{}, err
	}
	server, err := h.side(b, b.ServerNS, "server", dir, setup.Server)
	if err != nil {
		clean()
		return speed.Session{}, err
	}
	client, err := h.side(b, b.ClientNS, "client", dir, setup.Client)
	if err != nil {
		server.stop()
		clean()
		return speed.Session{}, err
	}
	s := speed.Session{Proxy: setup.Access.SOCKS, Target: speed.ServerAddr, Via: speed.ServerAddr}
	s.Stop = func() {
		client.stop()
		server.stop()
		clean()
	}
	s.RestartClient = func(beforeStart func()) (time.Duration, error) {
		client.stop()
		if beforeStart != nil {
			beforeStart()
		}
		start := time.Now()
		c, err := h.side(b, b.ClientNS, "client", dir, setup.Client)
		if err != nil {
			return 0, err
		}
		client = c
		return time.Since(start), nil
	}
	return s, nil
}
