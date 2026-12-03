//go:build fieldlab

package configs

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The end-to-end check of every configuration, on Linux as root with FIELDLAB_BIN naming a directory of the pinned
// binaries (by their versions.txt names): two network namespaces on a veth pair, the lab site in the server's, each
// protocol's server and client, and one fetch of the target through the tunnel. Each process's output is kept in the
// render directory (the privacy rows read it).
func TestEndToEnd(t *testing.T) {
	bin := os.Getenv("FIELDLAB_BIN")
	if bin == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_BIN (a directory of the lab binaries) and run as root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 is not installed")
	}
	site := filepath.Join(t.TempDir(), "site")
	if out, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "./site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, out)
	}
	protocols := All
	if only := os.Getenv("FIELDLAB_ONLY"); only != "" {
		protocols = nil
		for _, p := range strings.Split(only, ",") {
			protocols = append(protocols, Protocol(p))
		}
	}
	for _, p := range protocols {
		t.Run(string(p), func(t *testing.T) {
			if p == Naive && !exists(filepath.Join(bin, "naive")) {
				t.Skip("no naive binary (its release asset cannot be fetched in this container)")
			}
			lab := DefaultLab(t.TempDir())
			if keep := os.Getenv("FIELDLAB_KEEP"); keep != "" {
				lab.Dir = filepath.Join(keep, string(p))
				os.RemoveAll(lab.Dir)
				os.MkdirAll(lab.Dir, 0o755)
			}
			setup, err := Render(p, lab)
			if err != nil {
				t.Fatal(err)
			}
			n := newNetns(t, lab)
			_, cert, key, err := certs(lab)
			if err != nil {
				t.Fatal(err)
			}
			n.start(t, "server", "site", Command{Binary: site, Args: []string{
				"-http", fmt.Sprintf("0.0.0.0:%d", lab.TargetPort), "-https", fmt.Sprintf("%s:%d", lab.ServerIP, lab.SitePort),
				"-cert", cert, "-key", key}}, bin)
			n.side(t, "server", setup.Server, bin)
			n.side(t, "client", setup.Client, bin)
			args := []string{"-sS", "--max-time", "10", "-o", "-"}
			if setup.Access.SOCKS != "" {
				args = append(args, "--socks5-hostname", setup.Access.SOCKS)
			}
			var body []byte
			for range 20 {
				body, err = n.exec("client", "curl", append(args, "http://"+setup.Access.Target+"/")...)
				if err == nil {
					break
				}
				time.Sleep(500 * time.Millisecond)
			}
			if err != nil || !bytes.Contains(body, []byte("Field lab")) {
				t.Fatalf("fetch through %s: %v\n%s", p, err, body)
			}
		})
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// netns is one lab: a server and a client namespace on a veth pair, and the processes started in them.
type netns struct {
	lab   Lab
	names map[string]string
	procs []*exec.Cmd
}

func newNetns(t *testing.T, lab Lab) *netns {
	t.Helper()
	suffix := fmt.Sprint(time.Now().UnixNano() % 1e6)
	n := &netns{lab: lab, names: map[string]string{"server": "fls" + suffix, "client": "flc" + suffix}}
	run := func(args ...string) {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v\n%s", args, err, out)
		}
	}
	run("netns", "add", n.names["server"])
	run("netns", "add", n.names["client"])
	t.Cleanup(func() {
		for _, p := range n.procs {
			if p.Process != nil {
				p.Process.Kill()
				p.Wait()
			}
		}
		exec.Command("ip", "netns", "del", n.names["server"]).Run()
		exec.Command("ip", "netns", "del", n.names["client"]).Run()
	})
	run("link", "add", "vs"+suffix, "netns", n.names["server"], "type", "veth", "peer", "name", "vc"+suffix, "netns", n.names["client"])
	for side, addr := range map[string]string{"server": lab.ServerIP, "client": "10.200.0.2"} {
		dev := map[string]string{"server": "vs" + suffix, "client": "vc" + suffix}[side]
		run("-n", n.names[side], "address", "add", addr+"/24", "dev", dev)
		run("-n", n.names[side], "link", "set", dev, "up")
		run("-n", n.names[side], "link", "set", "lo", "up")
	}
	return n
}

func (n *netns) resolve(bin, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	if p := filepath.Join(bin, name); exists(p) {
		return p
	}
	return name
}

func (n *netns) exec(side, name string, args ...string) ([]byte, error) {
	return exec.Command("ip", append([]string{"netns", "exec", n.names[side], name}, args...)...).CombinedOutput()
}

func (n *netns) start(t *testing.T, side, label string, c Command, bin string) {
	t.Helper()
	log, err := os.Create(filepath.Join(n.lab.Dir, fmt.Sprintf("%s-%s.log", side, label)))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "ip", append([]string{"netns", "exec", n.names[side], n.resolve(bin, c.Binary)}, c.Args...)...)
	cmd.Env = append(os.Environ(), c.Env...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", c.Binary, err)
	}
	n.procs = append(n.procs, cmd)
}

func (n *netns) side(t *testing.T, side string, s Side, bin string) {
	t.Helper()
	for _, c := range s.Pre {
		if out, err := n.exec(side, n.resolve(bin, c.Binary), c.Args...); err != nil {
			t.Fatalf("%s pre %s %v: %v\n%s", side, c.Binary, c.Args, err, out)
		}
	}
	n.start(t, side, "daemon", s.Daemon, bin)
	if !n.ready(side, s.Ready) {
		log, _ := os.ReadFile(filepath.Join(n.lab.Dir, side+"-daemon.log"))
		t.Fatalf("%s not ready (%s):\n%s", side, s.Ready, log)
	}
	for _, c := range s.Setup {
		if out, err := n.exec(side, n.resolve(bin, c.Binary), c.Args...); err != nil {
			t.Fatalf("%s setup %s %v: %v\n%s", side, c.Binary, c.Args, err, out)
		}
	}
}

func (n *netns) ready(side, ready string) bool {
	kind, arg, _ := strings.Cut(ready, ":")
	for range 100 {
		var out []byte
		switch kind {
		case "file":
			if exists(arg) {
				return true
			}
		case "udp", "tcp":
			flag := map[string]string{"udp": "-Hlnu", "tcp": "-Hlnt"}[kind]
			out, _ = n.exec(side, "ss", flag, "sport = :"+arg)
			if len(bytes.TrimSpace(out)) > 0 {
				return true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}
