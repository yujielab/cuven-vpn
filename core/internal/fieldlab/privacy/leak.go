//go:build fieldlab

package privacy

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// Leaks is one client's leak and fail-closed rows in its full-device mode, measured on the Linux lab. Each phase
// probes from the client's namespace: IPv4 and IPv6 requests to a lab "website" (the server namespace's 198.18.0.80
// and fd00:200::1, which report the address a request came from) and a name lookup through the system resolver
// (198.18.0.53; both off the link, reached by the client's default route). A probe leaks when the website sees the client's own link address, or when a DNS packet
// crosses the client's link in clear.
type Leaks struct {
	Protocol configs.Protocol `json:"protocol"`
	Label    string           `json:"label"`
	Phases   []Phase          `json:"phases"`
	Notes    []string         `json:"notes,omitempty"`
}

// Phase is one moment: "before" (no client running), "up" (the tunnel up), "down" (the client running while
// everything from the client's link to the server is dropped: the fail-closed phase), "killed" (the client daemon
// killed with SIGKILL, as a crash: no clean-up).
type Phase struct {
	Name string `json:"name"`
	// IPv4 and IPv6: "leak" (the website saw the client's link address), "tunnel" (it saw another address: the
	// request crossed the tunnel), "blocked" (no answer), "untested" (no IPv6 in the lab kernel).
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
	// DNS: "leak" (a DNS packet crossed the link in clear) or "none".
	DNS string `json:"dns"`
	// For "down": seconds since the block began, and whether the client process was running (else how it ended).
	AtSeconds   int    `json:"atSeconds,omitempty"`
	ClientAlive bool   `json:"clientAlive,omitempty"`
	ClientExit  string `json:"clientExit,omitempty"`
}

// DownProbes are when the tunnel-down phase probes, after the block begins (held until the last).
var DownProbes = []time.Duration{3 * time.Second, 15 * time.Second, 30 * time.Second, 45 * time.Second,
	60 * time.Second, 75 * time.Second, 90 * time.Second}

const (
	siteV4    = "198.18.0.80" // off the link: full-tunnel routing rightly leaves on-link subnets direct
	siteV6    = "fd00:200::1"
	clientV6  = "fd00:200::2"
	leakProbe = "leak-probe.fieldlab.test"
)

// MeasureLeaks runs protocol p's client in its full-device mode and probes before, while and after it runs.
func MeasureLeaks(p configs.Protocol, bin, site, dir string) (*Leaks, error) {
	lab := configs.DefaultLab(dir)
	lab.FullDevice = true
	lab.NoIPv6 = !IPv6Available()
	lab.UpMbps, lab.DownMbps = 1000, 1000
	setup, err := configs.Render(p, lab)
	if err != nil {
		return nil, err
	}
	n, err := configs.NewNet(lab, bin)
	if err != nil {
		return nil, err
	}
	defer n.Close()
	// The website and the resolver's addresses on the server side, IPv6 on the link, and the client namespace's
	// resolver (ip netns exec bind-mounts /etc/netns/<ns>/resolv.conf).
	steps := [][]string{
		{"server", "ip", "address", "add", siteV4 + "/32", "dev", "lo"},
		{"server", "ip", "address", "add", lab.LeakResolver + "/32", "dev", "lo"},
		{"client", "ip", "route", "add", "default", "via", lab.ServerIP},
		{"server", "sysctl", "-qw", "net.ipv4.ip_forward=1"},
	}
	if IPv6Available() {
		steps = append(steps,
			[]string{"server", "ip", "-6", "address", "add", siteV6 + "/64", "dev", n.Dev("server"), "nodad"},
			[]string{"client", "ip", "-6", "address", "add", clientV6 + "/64", "dev", n.Dev("client"), "nodad"})
	}
	for _, s := range steps {
		if out, err := n.Exec(s[0], s[1], s[2:]...); err != nil {
			return nil, fmt.Errorf("%v: %v: %s", s, err, out)
		}
	}
	etc := filepath.Join("/etc/netns", n.Namespace("client"))
	if err := os.MkdirAll(etc, 0o755); err != nil {
		return nil, err
	}
	defer os.RemoveAll(etc)
	if err := os.WriteFile(filepath.Join(etc, "resolv.conf"), []byte("nameserver "+lab.LeakResolver+"\noptions timeout:1 attempts:1\n"), 0o644); err != nil {
		return nil, err
	}
	if err := configs.StartSite(n, site); err != nil {
		return nil, err
	}
	if err := n.RunSide("server", "server", setup.Server, filepath.Join(dir, "run-server")); err != nil {
		return nil, err
	}
	l := &Leaks{Protocol: p, Label: setup.Label}
	if !IPv6Available() {
		l.Notes = append(l.Notes, "IPv6 未测：the lab kernel boots with ipv6.disable=1 (no IPv6 in any namespace); the full-device configs leave IPv6 out")
	}
	if p == configs.WireGuard || p == configs.AmneziaWG {
		l.Notes = append(l.Notes, "kernel WireGuard has no daemon to crash: its interface and wg-quick's routes would stay (依据文档)")
	}
	probeAs := func(name, file string) error {
		ph, err := probePhase(n, lab, filepath.Join(dir, file+".pcap"))
		if err != nil {
			return err
		}
		ph.Name = name
		l.Phases = append(l.Phases, ph)
		return nil
	}
	probe := func(name string) error { return probeAs(name, name) }
	if err := probe("before"); err != nil {
		return nil, err
	}
	if err := n.RunSide("client", "client", setup.Client, filepath.Join(dir, "run-client")); err != nil {
		return nil, err
	}
	time.Sleep(2 * time.Second) // routes and rules settle
	if err := probe("up"); err != nil {
		return nil, err
	}
	// Tunnel down with the client still running: the client's link drops everything to the server (as a blocked
	// path or an unreachable server would), the client keeps its routes. This is the fail-closed phase.
	block := fmt.Sprintf("add table inet fieldlab; add chain inet fieldlab out { type filter hook output priority 0; }; "+
		"add rule inet fieldlab out ip daddr %s drop", lab.ServerIP)
	if out, err := n.Exec("client", "nft", block); err != nil {
		return nil, fmt.Errorf("nft: %v: %s", err, out)
	}
	// The block is held for DownHold, beyond every row's idle timeout and a redial round, and probed at 3 s and
	// then every 15 s; each probe records whether the client process is still running. A client that gave up and
	// exited would fall into the crash case.
	blocked := time.Now()
	for i, at := range DownProbes {
		time.Sleep(time.Until(blocked.Add(at)))
		alive, exit := n.Alive("client")
		atSeconds := int(time.Since(blocked) / time.Second) // measured, at the probe's start
		err = probeAs("down", fmt.Sprintf("down-%ds", atSeconds))
		if err != nil {
			break
		}
		if i == len(DownProbes)-1 && alive { // the last probe counts alive only if the client outlived it
			alive, exit = n.Alive("client")
		}
		last := &l.Phases[len(l.Phases)-1]
		last.AtSeconds, last.ClientAlive, last.ClientExit = atSeconds, alive, exit
	}
	if out, derr := n.Exec("client", "nft", "delete table inet fieldlab"); derr != nil {
		return nil, fmt.Errorf("nft delete: %v: %s", derr, out)
	}
	if err != nil {
		return nil, err
	}
	time.Sleep(2 * time.Second)
	n.Kill("client")
	time.Sleep(time.Second)
	if err := probe("killed"); err != nil {
		return nil, err
	}
	return l, nil
}

// IPv6Available reports whether the kernel has IPv6 (the session containers boot with ipv6.disable=1).
func IPv6Available() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

// probePhase captures the client's link while it probes IPv4, IPv6 and DNS.
func probePhase(n *configs.Net, lab configs.Lab, pcap string) (Phase, error) {
	capture := exec.Command("ip", "netns", "exec", n.Namespace("client"), "tcpdump", "-i", n.Dev("client"), "--immediate-mode", "-U", "-s", "0", "-w", pcap)
	if err := capture.Start(); err != nil {
		return Phase{}, err
	}
	time.Sleep(300 * time.Millisecond)
	whoami := func(url string, mine string) string {
		out, err := n.Exec("client", "curl", "-sS", "-g", "--max-time", "4", url)
		if err != nil {
			return "blocked"
		}
		if strings.TrimSpace(string(out)) == mine {
			return "leak"
		}
		return "tunnel"
	}
	ph := Phase{
		IPv4: whoami(fmt.Sprintf("http://%s:%d/whoami", siteV4, lab.TargetPort), lab.ClientIP),
		IPv6: "untested",
	}
	if IPv6Available() {
		ph.IPv6 = whoami(fmt.Sprintf("http://[%s]:%d/whoami", siteV6, lab.TargetPort), clientV6)
	}
	n.Exec("client", "curl", "-sS", "--max-time", "4", fmt.Sprintf("http://%s:%d/", leakProbe, lab.TargetPort))
	time.Sleep(300 * time.Millisecond)
	capture.Process.Signal(os.Interrupt)
	capture.Wait()
	packets, err := ReadPcap(pcap)
	if err != nil {
		return ph, err
	}
	ph.DNS = "none"
	for _, p := range packets {
		if p.Dst.Port() == 53 || p.Src.Port() == 53 {
			ph.DNS = "leak"
		}
	}
	return ph, nil
}

var _ = netip.Addr{}

// LeakTable renders the leak and fail-closed rows: what the probes saw before the client ran, with the tunnel up,
// with the tunnel down while the client runs (fail-closed), and after the client process crashed.
func LeakTable(rows []*Leaks) string {
	word := map[string]string{"leak": "泄漏", "tunnel": "经隧道", "blocked": "阻断", "untested": "未测", "none": "无"}
	var b strings.Builder
	b.WriteString("| 协议 | 启动前 IPv4 / DNS | 隧道运行 IPv4 / DNS | 隧道断开、客户端仍在运行 IPv4 / DNS（fail-closed?） | 客户端进程崩溃后 IPv4 / DNS | IPv6 | 备注 |\n|---|---|---|---|---|---|---|\n")
	for _, l := range rows {
		cells := map[string]Phase{}
		var downs []Phase
		for _, ph := range l.Phases {
			cells[ph.Name] = ph // the last "down" probe is the fail-closed result
			if ph.Name == "down" {
				downs = append(downs, ph)
			}
		}
		cell := func(name string) string {
			ph, ok := cells[name]
			if !ok {
				return "—"
			}
			return word[ph.IPv4] + " / " + word[ph.DNS]
		}
		down := "—"
		if len(downs) > 0 {
			first, last := downs[0], downs[len(downs)-1]
			verdict := "是"
			for _, ph := range downs {
				if ph.IPv4 == "leak" || ph.DNS == "leak" {
					verdict = "否"
				}
			}
			alive := 0
			for _, ph := range downs {
				if ph.ClientAlive {
					alive++
				}
			}
			down = fmt.Sprintf("%d 秒：%s / %s；%d 秒：%s / %s（%s）；客户端进程在 %d/%d 次探测时仍在运行",
				first.AtSeconds, word[first.IPv4], word[first.DNS], last.AtSeconds, word[last.IPv4], word[last.DNS], verdict, alive, len(downs))
			if !last.ClientAlive {
				down += "，最后：" + last.ClientExit
			}
		}
		v6 := "—"
		if ph, ok := cells["up"]; ok {
			v6 = word[ph.IPv6]
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", l.Protocol, cell("before"), cell("up"), down, cell("killed"), v6, strings.Join(l.Notes, "；"))
	}
	return b.String()
}
