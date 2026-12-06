//go:build fieldlab

package privacy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// fetRow is one line of shield's FET input: exactly these four keys, no address or time.
type fetRow struct {
	Protocol  string `json:"protocol"`
	Mode      string `json:"mode"`
	Transport string `json:"transport"`
	Payload   string `json:"payload"`
}

// TestFirstPackets writes FIELDLAB_OUT/fet-first-packets.jsonl: for each rival (and AmneziaWG with and without
// junk), FIELDLAB_FET_N (default 12) fresh client sessions, each fetching once, and the first client-to-server
// payload of every connection they open, as captured on the client's link. Linux, root, FIELDLAB_BIN, tcpdump.
func TestFirstPackets(t *testing.T) {
	bin, out := os.Getenv("FIELDLAB_BIN"), os.Getenv("FIELDLAB_OUT")
	if bin == "" || out == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_BIN and FIELDLAB_OUT and run as root")
	}
	n := 12
	if v := os.Getenv("FIELDLAB_FET_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	site := filepath.Join(t.TempDir(), "site")
	if b, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "../configs/site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, b)
	}
	type variant struct {
		p              configs.Protocol
		protocol, mode string
		noJunk         bool
	}
	variants := []variant{
		{configs.Hysteria2Brutal, "hysteria2", "brutal", false}, {configs.Hysteria2BBR, "hysteria2", "bbr", false},
		{configs.TUIC, "tuic-v5", "bbr", false}, {configs.VLESSReality, "vless-reality", "vision", false},
		{configs.Trojan, "trojan", "default", false}, {configs.Shadowsocks2022, "shadowsocks-2022", "2022-blake3-aes-128-gcm", false},
		{configs.AmneziaWG, "amneziawg", "junk", false}, {configs.AmneziaWG, "amneziawg", "no-junk", true},
		{configs.WireGuard, "wireguard", "default", false}, {configs.Naive, "naive", "default", false},
	}
	f, err := os.Create(filepath.Join(out, "fet-first-packets.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, v := range variants {
		if v.p == configs.Naive {
			if _, err := os.Stat(filepath.Join(bin, "naive")); err != nil {
				t.Logf("naive: no binary, pending")
				continue
			}
		}
		rows, err := firstPackets(rival(v.p, v.noJunk), bin, site, t.TempDir(), n)
		if err != nil {
			t.Errorf("%s %s: %v", v.protocol, v.mode, err)
			continue
		}
		for _, r := range rows {
			r.Protocol, r.Mode = v.protocol, v.mode
			enc.Encode(r)
		}
		t.Logf("%s %s: %d connections", v.protocol, v.mode, len(rows))
		if len(rows) < n {
			t.Errorf("%s %s: %d connections, want ≥ %d", v.protocol, v.mode, len(rows), n)
		}
	}
}

// renderFunc sets a configuration up for lab, with an optional step to run once the namespaces exist.
type renderFunc func(lab configs.Lab) (*configs.Setup, func(*configs.Net) error, error)

// rival renders rival p (AmneziaWG without junk when noJunk).
func rival(p configs.Protocol, noJunk bool) renderFunc {
	return func(lab configs.Lab) (*configs.Setup, func(*configs.Net) error, error) {
		lab.AmneziaNoJunk = noJunk
		s, err := configs.Render(p, lab)
		return s, nil, err
	}
}

func firstPackets(render renderFunc, bin, site, dir string, n int) ([]fetRow, error) {
	lab := configs.DefaultLab(dir)
	lab.UpMbps, lab.DownMbps = 1000, 1000
	setup, before, err := render(lab)
	if err != nil {
		return nil, err
	}
	net, err := configs.NewNet(lab, bin)
	if err != nil {
		return nil, err
	}
	defer net.Close()
	if err := configs.StartSite(net, site); err != nil {
		return nil, err
	}
	if before != nil {
		if err := before(net); err != nil {
			return nil, err
		}
	}
	if err := net.RunSide("server", "server", setup.Server, filepath.Join(dir, "run-server")); err != nil {
		return nil, err
	}
	// One capture per client session: a userspace WireGuard client binds a fresh ephemeral port, which the kernel
	// may hand out again, so flows across sessions cannot be told apart by their ports.
	server := netip.AddrPortFrom(netip.MustParseAddr(lab.ServerIP), uint16(lab.ServerPort))
	var rows []fetRow
	for i := range n {
		label := fmt.Sprintf("client%d", i)
		pcap := filepath.Join(dir, label+".pcap")
		capture := exec.Command("ip", "netns", "exec", net.Namespace("client"), "tcpdump", "-i", net.Dev("client"), "--immediate-mode", "-U", "-s", "0", "-w", pcap)
		var stderr syncBuffer
		capture.Stderr = &stderr
		if err := capture.Start(); err != nil {
			return nil, err
		}
		// tcpdump says "listening" once its socket is open; a client that is quicker would go uncaptured.
		for range 100 {
			if strings.Contains(stderr.String(), "listening") {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		if err := net.RunSide("client", label, setup.Client, filepath.Join(dir, "run-"+label)); err != nil {
			return nil, err
		}
		if body, err := net.Fetch(setup.Access, "/"); err != nil {
			return nil, fmt.Errorf("fetch: %v: %s", err, body)
		}
		net.Stop(label)
		time.Sleep(200 * time.Millisecond)
		capture.Process.Signal(os.Interrupt)
		capture.Wait()
		packets, err := ReadPcap(pcap)
		if err != nil {
			return nil, fmt.Errorf("%s: %v: %s", label, err, stderr.String())
		}
		before := len(rows)
		for _, p := range packets {
			if p.Dst == server && len(p.Payload) > 0 {
				transport := "tcp"
				if p.UDP {
					transport = "udp"
				}
				rows = append(rows, fetRow{Transport: transport, Payload: hex.EncodeToString(p.Payload)})
				break
			}
		}
		if len(rows) == before {
			return nil, fmt.Errorf("%s: no client payload to %s in %d packets: %s", label, server, len(packets), stderr.String())
		}
	}
	return rows, nil
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
