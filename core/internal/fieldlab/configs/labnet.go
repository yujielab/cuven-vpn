//go:build fieldlab

package configs

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Net is a minimal lab for checking configurations (TestEndToEnd and the privacy rows): a server and a client
// network namespace on one veth pair, and the processes started in them. fieldlab's runner is the real one; this
// exists so the configurations and their privacy rows can be checked on their own. Linux, root, iproute2.
type Net struct {
	Lab Lab
	// Bin is where binaries named by Command.Binary are looked up first.
	Bin   string
	names map[string]string
	devs  map[string]string
	procs map[string]*exec.Cmd
	order []string
}

var netSeq atomic.Uint32

// NewNet creates the two namespaces and the link: the server at lab.ServerIP/24, the client at 10.200.0.2/24.
func NewNet(lab Lab, bin string) (*Net, error) {
	id := fmt.Sprintf("%d%d", os.Getpid()%10000, netSeq.Add(1))
	n := &Net{Lab: lab, Bin: bin, procs: map[string]*exec.Cmd{},
		names: map[string]string{"server": "fls" + id, "client": "flc" + id},
		devs:  map[string]string{"server": "vs" + id, "client": "vc" + id}}
	steps := [][]string{
		{"netns", "add", n.names["server"]},
		{"netns", "add", n.names["client"]},
		{"link", "add", n.devs["server"], "netns", n.names["server"], "type", "veth", "peer", "name", n.devs["client"], "netns", n.names["client"]},
	}
	for side, addr := range map[string]string{"server": lab.ServerIP, "client": "10.200.0.2"} {
		steps = append(steps,
			[]string{"-n", n.names[side], "address", "add", addr + "/24", "dev", n.devs[side]},
			[]string{"-n", n.names[side], "link", "set", n.devs[side], "up"},
			[]string{"-n", n.names[side], "link", "set", "lo", "up"})
	}
	for _, args := range steps {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			n.Close()
			return nil, fmt.Errorf("ip %v: %v: %s", args, err, out)
		}
	}
	return n, nil
}

// Dev returns the side's veth device (for captures).
func (n *Net) Dev(side string) string { return n.devs[side] }

// Namespace returns the side's namespace name.
func (n *Net) Namespace(side string) string { return n.names[side] }

// Close stops every process and deletes the namespaces.
func (n *Net) Close() {
	for i := len(n.order) - 1; i >= 0; i-- {
		n.Stop(n.order[i])
	}
	exec.Command("ip", "netns", "del", n.names["server"]).Run()
	exec.Command("ip", "netns", "del", n.names["client"]).Run()
}

func (n *Net) resolve(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	if p := filepath.Join(n.Bin, name); fileExists(p) {
		return p
	}
	return name
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// Exec runs a command in the side's namespace and returns its combined output.
func (n *Net) Exec(side, name string, args ...string) ([]byte, error) {
	return exec.Command("ip", append([]string{"netns", "exec", n.names[side], n.resolve(name)}, args...)...).CombinedOutput()
}

// Start starts c in the side's namespace as process label, with its output in Lab.Dir/<label>.log, its working
// directory dir (created) and extra environment.
func (n *Net) Start(side, label string, c Command, dir string, env ...string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	log, err := os.Create(filepath.Join(n.Lab.Dir, label+".log"))
	if err != nil {
		return err
	}
	cmd := exec.Command("ip", append([]string{"netns", "exec", n.names[side], n.resolve(c.Binary)}, c.Args...)...)
	cmd.Env = append(append(os.Environ(), c.Env...), env...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return fmt.Errorf("start %s: %w", c.Binary, err)
	}
	n.procs[label] = cmd
	n.order = append(n.order, label)
	return nil
}

// Stop stops process label (SIGTERM, then SIGKILL after a second) and waits for it.
func (n *Net) Stop(label string) {
	cmd := n.procs[label]
	if cmd == nil || cmd.Process == nil {
		return
	}
	delete(n.procs, label)
	cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		cmd.Process.Kill()
		<-done
	}
}

// RunSide runs a Side as process label: Pre, the daemon (working directory dir), the wait for Ready, then Setup.
func (n *Net) RunSide(side, label string, s Side, dir string, env ...string) error {
	for _, c := range s.Pre {
		if out, err := n.Exec(side, c.Binary, c.Args...); err != nil {
			return fmt.Errorf("%s pre %s %v: %v: %s", side, c.Binary, c.Args, err, out)
		}
	}
	if err := n.Start(side, label, s.Daemon, dir, env...); err != nil {
		return err
	}
	if !n.Ready(side, s.Ready) {
		log, _ := os.ReadFile(filepath.Join(n.Lab.Dir, label+".log"))
		return fmt.Errorf("%s not ready (%s): %s", label, s.Ready, log)
	}
	for _, c := range s.Setup {
		if out, err := n.Exec(side, c.Binary, c.Args...); err != nil {
			return fmt.Errorf("%s setup %s %v: %v: %s", side, c.Binary, c.Args, err, out)
		}
	}
	return nil
}

// Ready waits up to 10 s for a Side's Ready condition.
func (n *Net) Ready(side, ready string) bool {
	kind, arg, _ := strings.Cut(ready, ":")
	for range 100 {
		switch kind {
		case "file":
			if fileExists(arg) {
				return true
			}
		case "udp", "tcp":
			flag := map[string]string{"udp": "-Hlnu", "tcp": "-Hlnt"}[kind]
			if out, _ := n.Exec(side, "ss", flag, "sport = :"+arg); len(bytes.TrimSpace(out)) > 0 {
				return true
			}
		default:
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// Fetch GETs path from the target through the tunnel from the client namespace (retrying for up to 10 s) and
// returns the body.
func (n *Net) Fetch(a Access, path string) ([]byte, error) {
	args := []string{"-sS", "--max-time", "10", "-o", "-"}
	if a.SOCKS != "" {
		args = append(args, "--socks5-hostname", a.SOCKS)
	}
	var out []byte
	var err error
	for range 20 {
		if out, err = n.Exec("client", "curl", append(args, "http://"+a.Target+path)...); err == nil {
			return out, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return out, err
}
