//go:build fieldlab

package privacy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// Measured is one protocol's measured privacy rows on the Linux lab (DESIGN18 §2.3), for one log level.
type Measured struct {
	Protocol configs.Protocol `json:"protocol"`
	LogLevel string           `json:"logLevel"` // "default" or "debug"
	// Logs: what the server's and the client's output holds after two sessions fetched a marked URL.
	ServerLogs LogFindings `json:"serverLogs"`
	ClientLogs LogFindings `json:"clientLogs"`
	// Files written anywhere on the machine by the server and client (outside the render directory), relative names.
	FilesWritten []string `json:"filesWritten"`
	// Metadata on the client's link (default level only).
	Hellos []Hello `json:"hellos,omitempty"`
	// ServerGroups is the key-exchange group each ServerHello selected (0: not found).
	ServerGroups []uint16 `json:"serverGroups,omitempty"`
	// StableSame and StablePrefix compare the first client payload of two sessions (see StableBytes); FirstSize is
	// the size of each session's first payload.
	StableSame   int   `json:"stableSame"`
	StablePrefix int   `json:"stablePrefix"`
	FirstSize    []int `json:"firstSize,omitempty"`
	// ConnectPackets and ConnectExchanges are the packets either way, and their exchanges, in the ConnectSeconds
	// after the second session started (its connect episode, two small requests included).
	ConnectSeconds   int `json:"connectSeconds"`
	ConnectPackets   int `json:"connectPackets"`
	ConnectExchanges int `json:"connectExchanges"`
	// ConnectDetail and IdleDetail are each exchange of the two windows.
	ConnectDetail []Exchange `json:"connectDetail,omitempty"`
	IdleDetail    []Exchange `json:"idleDetail,omitempty"`
	// IdleSeconds is how long the tunnel stayed idle, from ConnectSeconds after the second session started; IdlePackets the packets either way meanwhile, IdleExchanges
	// the exchanges they form (packets less than ExchangeGap apart are one) and KeepaliveMedianMs the median spacing
	// of the exchanges' starts (0: fewer than two).
	IdleSeconds       int      `json:"idleSeconds"`
	IdlePackets       int      `json:"idlePackets"`
	IdleExchanges     int      `json:"idleExchanges"`
	KeepaliveMedianMs int64    `json:"keepaliveMedianMs"`
	Notes             []string `json:"notes,omitempty"`
	// EngineOnly marks a row whose client is an engine in a test role, not the shipped app: its client log and
	// files cells cover that process only.
	EngineOnly bool `json:"engineOnly,omitempty"`
	// SNIMode qualifies an empty SNI (Solomon's IP mode).
	SNIMode string `json:"sniMode,omitempty"`
}

// LogFindings says which identifying values a process's output held.
type LogFindings struct {
	Bytes int `json:"bytes"`
	// ClientAddress: the client's lab address (what a server log would hold of a real user's IP).
	ClientAddress bool `json:"clientAddress"`
	// Destination: the target's address (where the user went).
	Destination bool `json:"destination"`
	// URLPath: the marked path (the full URL of a plain-HTTP request).
	URLPath bool `json:"urlPath"`
}

// Options control a measurement.
type Options struct {
	Bin, Site string        // the binaries directory and the lab site binary
	Dir       string        // a fresh directory for the render and logs (excluded from FilesWritten)
	RunDir    string        // where the processes' working directories and HOME go (included in FilesWritten)
	Idle      time.Duration // the idle window for keepalives (default-level runs)
	LogLevel  string        // "" or "debug"
	// Setup, when set, is measured instead of configs.Render(p) (Cuven Solomon's rows, built from this checkout);
	// Before then runs once the namespaces exist, before the server side starts (the WireGuard server behind the
	// relay).
	Setup  *configs.Setup
	Before func(n *configs.Net) error
}

// ConnectWindow is the connect episode: the idle window starts this long after the session starts.
const ConnectWindow = 60 * time.Second

// Measure runs protocol p twice through the lab (two client sessions, each fetching a marked URL), then idles, and
// reports what the logs, the file system and the client's link show.
func Measure(p configs.Protocol, o Options) (*Measured, error) {
	lab := configs.DefaultLab(o.Dir)
	lab.LogLevel = o.LogLevel
	lab.UpMbps, lab.DownMbps = 1000, 1000 // the veth is unshaped; Brutal states a rate above anything it reaches
	var setup configs.Setup
	if o.Setup != nil {
		setup = *o.Setup
	} else {
		s, err := configs.Render(p, lab)
		if err != nil {
			return nil, err
		}
		setup = *s
	}
	n, err := configs.NewNet(lab, o.Bin)
	if err != nil {
		return nil, err
	}
	defer n.Close()
	level := o.LogLevel
	if level == "" {
		level = "default"
	}
	m := &Measured{Protocol: p, LogLevel: level}
	if err := startSite(n, o.Site); err != nil {
		return nil, err
	}
	pcap := filepath.Join(o.Dir, "client.pcap")
	capture := exec.Command("ip", "netns", "exec", n.Namespace("client"), "tcpdump", "-i", n.Dev("client"), "-U", "-s", "0", "-w", pcap)
	if err := capture.Start(); err != nil {
		return nil, fmt.Errorf("tcpdump: %w", err)
	}
	defer func() { capture.Process.Signal(os.Interrupt); capture.Wait() }()
	time.Sleep(300 * time.Millisecond)
	stamp := filepath.Join(o.Dir, ".stamp")
	os.WriteFile(stamp, nil, 0o600)
	time.Sleep(10 * time.Millisecond)
	runDir := func(label string) string { return filepath.Join(o.RunDir, string(p)+"-"+level+"-"+label) }
	home := func(label string) string { return "HOME=" + runDir(label) }
	if o.Before != nil {
		if err := o.Before(n); err != nil {
			return nil, err
		}
	}
	if err := n.RunSide("server", "server", setup.Server, runDir("server"), home("server")); err != nil {
		return nil, err
	}
	marker := "/privacy-marker-" + randomHex(6)
	var connected time.Time // the second session's start: its connect episode runs from here
	for i, label := range []string{"client", "client2"} {
		if label == "client2" {
			connected = time.Now()
		}
		if err := n.RunSide("client", label, setup.Client, runDir(label), home(label)); err != nil {
			return nil, err
		}
		if body, err := n.Fetch(setup.Access, fmt.Sprintf("%s-%d", marker, i)); err != nil {
			return nil, fmt.Errorf("fetch %d: %v: %s", i, err, body)
		}
		// The fetch must have crossed the tunnel (see configs.Net.Via).
		want := lab.ServerIP
		if setup.Access.SOCKS == "" {
			want = lab.TunnelClientIP
		}
		if via, err := n.Via(setup.Access); err != nil || via != want {
			return nil, fmt.Errorf("the request came from %q, not through the tunnel (%s): %v", via, want, err)
		}
		if label == "client" {
			n.Stop(label)
			time.Sleep(200 * time.Millisecond)
		}
	}
	// The connect episode is the first ConnectWindow after the session starts (with its two small requests); the
	// idle window begins after it, so a client's start-up traffic (Solomon's front connect episode, say) is not
	// counted as idle cover.
	if o.Idle > 0 && connected.IsZero() {
		return nil, fmt.Errorf("no second session started: the connect and idle windows have no start")
	}
	idleFrom := connected.Add(ConnectWindow)
	if o.Idle > 0 {
		time.Sleep(time.Until(idleFrom) + o.Idle)
	}
	idleTo := time.Now()
	m.IdleSeconds = int(o.Idle / time.Second)
	n.Stop("client2")
	n.Stop("server")
	time.Sleep(200 * time.Millisecond)
	capture.Process.Signal(os.Interrupt)
	capture.Wait()

	clientIP := lab.ClientIP
	target := strings.Split(setup.Access.Target, ":")[0]
	for _, f := range []struct {
		dst   *LogFindings
		names []string
	}{{&m.ServerLogs, []string{"server"}}, {&m.ClientLogs, []string{"client", "client2"}}} {
		for _, name := range f.names {
			data, _ := os.ReadFile(filepath.Join(o.Dir, name+".log"))
			f.dst.Bytes += len(data)
			f.dst.ClientAddress = f.dst.ClientAddress || bytes.Contains(data, []byte(clientIP))
			f.dst.Destination = f.dst.Destination || bytes.Contains(data, []byte(target+":"+fmt.Sprint(lab.TargetPort))) ||
				bytes.Contains(data, []byte(target+"]:"+fmt.Sprint(lab.TargetPort)))
			f.dst.URLPath = f.dst.URLPath || bytes.Contains(data, []byte(marker))
		}
	}
	m.FilesWritten, err = filesNewer(stamp, o.Dir, o.RunDir)
	if err != nil {
		m.Notes = append(m.Notes, "file scan: "+err.Error())
	}
	packets, err := ReadPcap(pcap)
	if err != nil {
		return nil, err
	}
	server := netip.AddrPortFrom(netip.MustParseAddr(lab.ServerIP), uint16(lab.ServerPort))
	m.Hellos = ClientHellos(packets, server)
	m.ServerGroups = ServerGroups(packets, server)
	flows := FirstPayloads(packets, server, 1)
	for _, f := range flows {
		if len(f) > 0 {
			m.FirstSize = append(m.FirstSize, len(f[0]))
		}
	}
	if len(flows) >= 2 && len(flows[0]) > 0 && len(flows[len(flows)-1]) > 0 {
		m.StableSame, m.StablePrefix = StableBytes(flows[0][0], flows[len(flows)-1][0])
	}
	if o.Idle > 0 {
		m.ConnectPackets, m.ConnectExchanges, _ = Idle(packets, server, connected, idleFrom)
		m.ConnectSeconds = int(ConnectWindow / time.Second)
		m.ConnectDetail = Exchanges(packets, server, connected, idleFrom)
		m.IdleDetail = Exchanges(packets, server, idleFrom, idleTo)
		count, exchanges, gaps := Idle(packets, server, idleFrom, idleTo)
		m.IdlePackets, m.IdleExchanges = count, exchanges
		m.KeepaliveMedianMs = Median(gaps).Milliseconds()
	}
	return m, nil
}

func startSite(n *configs.Net, site string) error { return configs.StartSite(n, site) }

func randomHex(k int) string {
	b := make([]byte, k)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// filesNewer lists regular files modified after stamp anywhere on the root file system, except the render
// directory, kernel and device trees, and caches the lab itself writes (Go, apt, the session's own directories).
func filesNewer(stamp, renderDir, runDir string) ([]string, error) {
	prune := []string{"/proc", "/sys", "/dev", "/root/.cache", "/root/go", "/home/user", "/var/lib/apt", "/var/cache",
		"/var/lib/dpkg", "/tmp/claude-0", "/tmp/claude-code*", "/root/.claude", "/root/.config/go", renderDir}
	args := []string{"/", "-xdev", "("}
	for i, p := range prune {
		if i > 0 {
			args = append(args, "-o")
		}
		args = append(args, "-path", p)
	}
	args = append(args, ")", "-prune", "-o", "-type", "f", "-newer", stamp, "-print")
	out, err := exec.Command("find", args...).Output()
	var files []string
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f == "" || strings.HasPrefix(f, "/tmp/go-build") {
			continue
		}
		if rel, ok := strings.CutPrefix(f, runDir+"/"); ok {
			f = "<run>/" + rel
		}
		files = append(files, f)
	}
	sort.Strings(files)
	return files, err
}
