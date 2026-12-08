//go:build fieldlab && advlab && linux

// Package romecore runs the Rome row's product client in romelab (ROME-CLIENT §10, task T1, shape's half): the app's
// core/mobile Engine on a Rome session, fed from a kernel TUN device in the bridge's client namespace as the tunnel
// extension feeds it (cmd/cuven-romecore-labclient). romelab's row (tlab's half) starts the relay as for the lab
// client, then Start here in place of cuven-rome-labclient.
//
// Routing: the relay and the origin share speed.ServerAddr, and a route for it into the TUN device would carry the
// relay's own QUIC. The origin is therefore reached at InnerServer, an address SetupServer adds to the server
// namespace's loopback (the origin listens on every address there). The relay dials it locally, so the origin sees
// the requests from InnerServer: the session's Via.
package romecore

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// Binary is the client's file name in the lab's bin directory.
const Binary = "cuven-romecore-labclient"

// Addresses of the TUN path: the device's own address and the origin's inner address.
var (
	TUNAddr     = netip.MustParseAddr("10.233.0.2")
	InnerServer = netip.MustParseAddr("10.233.1.1")
)

// SetupServer adds InnerServer to the server namespace's loopback; call it once per bridge, before Start.
func SetupServer(b *speed.Bridge) error {
	out, err := b.Command(b.ServerNS, "ip", "addr", "add", netip.PrefixFrom(InnerServer, 32).String(), "dev", "lo").CombinedOutput()
	if err != nil {
		return fmt.Errorf("romecore: add %v to the server namespace: %v: %s", InnerServer, err, out)
	}
	return nil
}

// Client is the product client's configuration in a row.
type Client struct {
	// Bin holds Binary; Link is the file with the ROME1: link (romelab's Files.Link); Dir keeps the client's log,
	// ready and stats files.
	Bin, Link, Dir string
	// MTU of the TUN device and the engine (0: 1280, the app's).
	MTU int
	// Transport is Engine.SetTransportPreference: 0 自动 (carrier Q first), 1 prefer TCP (carrier T first), 2
	// HTTPS/3 only (carrier Q only).
	Transport int
	// Env are extra KEY=VALUE variables of the client process (after PATH and HOME; a later entry wins); Args are
	// appended to its command line (cmd/cuven-romecore-labclient's flags: -high-security, -dial-first, -block-lan,
	// -tickets FILE, -exp IDS).
	Env, Args []string
	// CarrierLog, when set, is a file the client appends its session's carrier and 0-RTT state to at each change
	// (speed.CarrierStateFile: the matrix records it per run).
	CarrierLog string
}

// Running is a started client.
type Running struct {
	c     Client
	b     *speed.Bridge
	cmd   *exec.Cmd
	log   *os.File
	exit  chan error
	Ready time.Duration // launch to session up
}

// ErrConnectFailed: the client could not connect its session (exit status 3): the row's failure.
var ErrConnectFailed = errors.New("romecore: the Rome session did not connect")

// Start starts the client in the bridge's client namespace and waits until its session is up (60 s at most).
func (c Client) Start(b *speed.Bridge) (*Running, error) {
	mtu := c.MTU
	if mtu == 0 {
		mtu = 1280
	}
	ready := filepath.Join(c.Dir, "romecore.ready")
	_ = os.Remove(ready)
	log, err := os.OpenFile(filepath.Join(c.Dir, "romecore.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	args := []string{"-link", c.Link, "-tun", "flrome0",
		"-addr", TUNAddr.String(), "-route", netip.PrefixFrom(InnerServer, 32).String(), "-mtu", strconv.Itoa(mtu),
		"-transport", strconv.Itoa(c.Transport),
		"-stats", c.StatsFile(), "-ready", ready}
	if c.CarrierLog != "" {
		args = append(args, "-carrier-log", c.CarrierLog)
	}
	cmd := b.Command(b.ClientNS, filepath.Join(c.Bin, Binary), append(args, c.Args...)...)
	cmd.Env = append(cmd.Env, c.Env...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = c.Dir, log, log
	launched := time.Now()
	if err := cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	r := &Running{c: c, b: b, cmd: cmd, log: log, exit: make(chan error, 1)}
	go func() { r.exit <- cmd.Wait() }()
	deadline := time.After(60 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			r.Ready = time.Since(launched)
			return r, nil
		}
		select {
		case err := <-r.exit:
			log.Close()
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() == 3 {
				return nil, ErrConnectFailed
			}
			return nil, fmt.Errorf("romecore: client exited: %v (see %s)", err, log.Name())
		case <-deadline:
			r.Stop()
			return nil, ErrConnectFailed
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// StatsFile is where the client writes the engine's Stats (JSON, every second and at exit).
func (c Client) StatsFile() string { return filepath.Join(c.Dir, "romecore-stats.json") }

// Session returns the speed session for r: no proxy, the origin at InnerServer.
func (r *Running) Session() speed.Session {
	return speed.Session{Target: InnerServer, Via: InnerServer, Stop: r.Stop, RestartClient: r.restart}
}

func (r *Running) restart(beforeStart func()) (time.Duration, error) {
	r.Stop()
	if beforeStart != nil {
		beforeStart()
	}
	n, err := r.c.Start(r.b)
	if err != nil {
		return 0, err
	}
	*r = *n
	return r.Ready, nil
}

// PID is the client's process ID (of ip netns exec, which execs it); 0 once stopped.
func (r *Running) PID() int {
	if r.cmd == nil || r.cmd.Process == nil {
		return 0
	}
	return r.cmd.Process.Pid
}

// PathChange reports a new path to the engine (Engine.NetworkChanged): the session resumes on a new connection.
func (r *Running) PathChange() error { return r.cmd.Process.Signal(syscall.SIGUSR1) }

// CheckConnection asks the engine to check its path (Engine.CheckConnection).
func (r *Running) CheckConnection() error { return r.cmd.Process.Signal(syscall.SIGUSR2) }

// Stats reads the engine's latest Stats: mobile.Stats marshalled with its Go field names (the Rome counters, H1's
// resumed / flows resumed / flows lost / 0-RTT / carrier, appear once H1 is on dev).
func (r *Running) Stats() (map[string]any, error) {
	b, err := os.ReadFile(r.c.StatsFile())
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// Stop stops the client (SIGINT, then SIGKILL after 3 s); its final Stats are written on the way out.
func (r *Running) Stop() {
	if r.cmd == nil || r.cmd.Process == nil {
		return
	}
	_ = r.cmd.Process.Signal(os.Interrupt)
	select {
	case <-r.exit:
	case <-time.After(3 * time.Second):
		_ = r.cmd.Process.Kill()
		<-r.exit
	}
	r.log.Close()
	r.cmd = nil
}
