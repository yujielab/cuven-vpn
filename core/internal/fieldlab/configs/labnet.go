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
	procs map[string]*proc
	order []string
}

var netSeq atomic.Uint32

// NewNet creates the two namespaces and the link: the server at lab.ServerIP/24, the client at lab.ClientIP/24.
func NewNet(lab Lab, bin string) (*Net, error) {
	id := fmt.Sprintf("%d%d", os.Getpid()%10000, netSeq.Add(1))
	n := &Net{Lab: lab, Bin: bin, procs: map[string]*proc{},
		names: map[string]string{"server": "fls" + id, "client": "flc" + id},
		devs:  map[string]string{"server": "vs" + id, "client": "vc" + id}}
	steps := [][]string{
		{"netns", "add", n.names["server"]},
		{"netns", "add", n.names["client"]},
		{"link", "add", n.devs["server"], "netns", n.names["server"], "type", "veth", "peer", "name", n.devs["client"], "netns", n.names["client"]},
	}
	for side, addr := range map[string]string{"server": lab.ServerIP, "client": lab.ClientIP} {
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

// resolve is Resolve for n.Bin; a missing pinned binary resolves to a path that does not exist, so the command
// fails instead of running whatever is on PATH.
func (n *Net) resolve(name string) string {
	p, err := Resolve(n.Bin, name)
	if err != nil {
		return filepath.Join(n.Bin, name)
	}
	return p
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// labEnv is the environment every lab process starts from: PATH and nothing else, so no proxy setting of the host
// (HTTPS_PROXY, NO_PROXY: curl applies NO_PROXY to SOCKS proxies too) and no other variable leaks into a run.
func labEnv(extra ...string) []string {
	return append([]string{"PATH=" + os.Getenv("PATH")}, extra...)
}

// Exec runs a command in the side's namespace and returns its combined output.
func (n *Net) Exec(side, name string, args ...string) ([]byte, error) {
	cmd := exec.Command("ip", append([]string{"netns", "exec", n.names[side], n.resolve(name)}, args...)...)
	cmd.Env = labEnv("HOME=" + n.Lab.Dir)
	return cmd.CombinedOutput()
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
	cmd.Env = labEnv(append(append([]string{"HOME=" + dir}, c.Env...), env...)...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		return fmt.Errorf("start %s: %w", c.Binary, err)
	}
	p := &proc{cmd: cmd, done: make(chan struct{})}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	n.procs[label] = p
	n.order = append(n.order, label)
	return nil
}

// Kill ends process label with SIGKILL, as a crash would: no clean-up runs (ip netns exec replaced itself with
// the daemon, so the process is the daemon).
func (n *Net) Kill(label string) {
	p := n.procs[label]
	if p == nil {
		return
	}
	delete(n.procs, label)
	p.cmd.Process.Kill()
	<-p.done
}

// Stop stops process label (SIGTERM, then SIGKILL after a second) and waits for it.
func (n *Net) Stop(label string) {
	p := n.procs[label]
	if p == nil {
		return
	}
	delete(n.procs, label)
	p.cmd.Process.Signal(os.Interrupt)
	select {
	case <-p.done:
	case <-time.After(time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}

// Alive reports whether process label is still running, or else how it ended.
func (n *Net) Alive(label string) (alive bool, exit string) {
	p := n.procs[label]
	if p == nil {
		return false, "not started or already stopped"
	}
	select {
	case <-p.done:
		if p.err == nil {
			return false, "exited with status 0"
		}
		return false, p.err.Error()
	default:
		return true, ""
	}
}

// proc is a process started by Start.
type proc struct {
	cmd  *exec.Cmd
	done chan struct{} // closed when it has exited
	err  error         // its Wait result, once done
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
	ready := s.Ready
	if text, ok := strings.CutPrefix(ready, "log:"); ok {
		ready = "log:" + label + ":" + text // this process's own output
	}
	if !n.Ready(side, ready) {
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
	for range 300 {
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
		case "log":
			// "log:LABEL:TEXT": the process started as LABEL printed TEXT.
			label, text, _ := strings.Cut(arg, ":")
			if data, _ := os.ReadFile(filepath.Join(n.Lab.Dir, label+".log")); bytes.Contains(data, []byte(text)) {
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
// returns the body. FetchVia checks that the request really crossed the tunnel.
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

// StartSite starts the lab site (configs/site, built at path site) in the server namespace: the plain target on
// TargetPort and the HTTPS site on SitePort, with the render's test certificate.
func StartSite(n *Net, site string) error {
	_, cert, key, err := certs(n.Lab)
	if err != nil {
		return err
	}
	return n.Start("server", "site", Command{Binary: site, Args: []string{
		"-http", fmt.Sprintf(":%d", n.Lab.TargetPort), "-https", fmt.Sprintf("%s:%d", n.Lab.ServerIP, n.Lab.SitePort),
		"-cert", cert, "-key", key}}, filepath.Join(n.Lab.Dir, "run-site"))
}

// Via asks the site's /whoami, through the tunnel, which address the request came from: the server's own address
// for a proxy (the server fetched it), the client's tunnel address for the WireGuard family. Anything else, above all
// the client's lab address (a direct request), means the request did not cross the tunnel.
func (n *Net) Via(a Access) (string, error) {
	body, err := n.Fetch(a, "/whoami")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}
