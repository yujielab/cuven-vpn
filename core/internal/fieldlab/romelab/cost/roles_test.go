//go:build fieldlab && advlab && linux

// Package cost is package E of the Rome-against-Hysteria 2 measurement (docs/roadmap/handoff/rome-fieldlab.md §4.E):
// what the servers log, the default egress policy, CPU and memory per GB, UDP overhead, idle packets, Rome's
// per-user limits and the wire overhead of a download. Lab-only; runs as root through romelab/run.sh's wrapper.
package cost

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// The test binary re-executes itself inside a namespace for these roles (beside speed's origin and driver).
const (
	roleEnv = "ROMELAB_COST_ROLE"
	specEnv = "ROMELAB_COST_SPEC"
)

func TestMain(m *testing.M) {
	if role := os.Getenv(roleEnv); role != "" {
		out, err := runRole(role, os.Getenv(specEnv))
		if err != nil {
			fmt.Fprintln(os.Stderr, "cost role:", err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		os.Exit(0)
	}
	speed.RunRole()
	os.Exit(m.Run())
}

// spec is a role's input.
type spec struct {
	// listen: TCP ports answering "reached <local address>\n", and a UDP echo port, on every address.
	TCP []int
	UDP int
	// get, probe, udp: the SOCKS5 proxy, and the target ("host:port").
	Proxy, Target string
	// get: bytes to fetch from the origin.
	N int64
	// udp: Via is "direct" (send to Local, a forwarder) or "socks" (UDP ASSOCIATE on Proxy).
	Via, Local       string
	Size, Count, Gap int // Gap in ms
	Wait             int // ms to wait for echoes after the last send
}

// out is a role's output.
type out struct {
	Bytes   int64   `json:",omitempty"`
	Seconds float64 `json:",omitempty"`
	// FirstNs and LastNs are the Unix times of the first and the last byte read (get).
	FirstNs, LastNs int64 `json:",omitempty"`
	// Rep is the SOCKS5 reply code (probe), Data what the destination sent.
	Rep  int    `json:",omitempty"`
	Data string `json:",omitempty"`
	// Sent and Got count datagrams (udp).
	Sent, Got int    `json:",omitempty"`
	Err       string `json:",omitempty"`
}

func runRole(role, raw string) (out, error) {
	var s spec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return out{}, err
	}
	switch role {
	case "listen":
		return out{}, listen(s)
	case "get":
		return get(s), nil
	case "probe":
		return probe(s), nil
	case "udp":
		return udp(s), nil
	}
	return out{}, fmt.Errorf("unknown role %q", role)
}

// role runs a role in ns and returns its output.
func role(b *speed.Bridge, ns, name string, s spec) (out, error) {
	raw, _ := json.Marshal(s)
	cmd := b.Command(ns, self())
	cmd.Env = append(speed.CleanEnv(), roleEnv+"="+name, specEnv+"="+string(raw))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		return out{}, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	var o out
	if err := json.Unmarshal(data, &o); err != nil {
		return out{}, fmt.Errorf("%s output %q: %v", name, data, err)
	}
	return o, nil
}

// startListen starts the listen role in ns and waits until it is ready.
func startListen(b *speed.Bridge, ns string, s spec) (stop func(), err error) {
	raw, _ := json.Marshal(s)
	cmd := b.Command(ns, self())
	cmd.Env = append(speed.CleanEnv(), roleEnv+"=listen", specEnv+"="+string(raw))
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop = func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	line, _ := bufio.NewReader(pipe).ReadString('\n')
	if strings.TrimSpace(line) != "ready" {
		stop()
		return nil, fmt.Errorf("listen role did not start: %q", line)
	}
	return stop, nil
}

func self() string {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return p
}

func listen(s spec) error {
	for _, port := range s.TCP {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			return err
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					fmt.Fprintf(c, "reached %s from %s\n", c.LocalAddr(), c.RemoteAddr())
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
					_, _ = io.Copy(io.Discard, c)
				}()
			}
		}()
	}
	if s.UDP != 0 {
		// One socket per local address, so an echo leaves from the address the datagram came to.
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ipn.IP, Port: s.UDP})
			if err != nil {
				return err
			}
			go func() {
				buf := make([]byte, 65536)
				for {
					n, peer, err := c.ReadFromUDP(buf)
					if err != nil {
						return
					}
					_, _ = c.WriteToUDP(buf[:n], peer)
				}
			}()
		}
	}
	fmt.Println("ready")
	select {}
}

// socks5 opens a CONNECT to target through proxy and returns the connection and the reply code.
func socks5(proxy, target string) (net.Conn, int, error) {
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return nil, -1, err
	}
	rep, err := socks5Request(c, 1, target)
	if err != nil || rep != 0 {
		c.Close()
		if err == nil {
			err = fmt.Errorf("SOCKS5 reply %d", rep)
		}
		return nil, rep, err
	}
	return c, 0, nil
}

// socks5Request greets (no authentication) and sends a request; it returns the reply code and consumes the bound
// address.
func socks5Request(c net.Conn, cmd byte, target string) (int, error) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return -1, err
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return -1, err
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return -1, err
	}
	port, _ := strconv.Atoi(portText)
	req := []byte{5, cmd, 0}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		req = append(append(req, 1), ip.AsSlice()...)
	} else {
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		return -1, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return -1, err
	}
	n := 0
	switch head[3] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return -1, err
		}
		n = int(l[0])
	}
	bound := make([]byte, n+2)
	if _, err := io.ReadFull(c, bound); err != nil {
		return -1, err
	}
	boundAddr = bound
	return int(head[1]), nil
}

// boundAddr is the last reply's bound address and port (IPv4: 4 + 2 bytes), for UDP ASSOCIATE.
var boundAddr []byte

// get fetches N bytes from the origin ("GET n") through the proxy.
func get(s spec) out {
	began := time.Now()
	c, _, err := socks5(s.Proxy, s.Target)
	if err != nil {
		return out{Err: err.Error()}
	}
	defer c.Close()
	if _, err := fmt.Fprintf(c, "GET %d\n", s.N); err != nil {
		return out{Err: err.Error()}
	}
	var o out
	buf := make([]byte, 256<<10)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			now := time.Now().UnixNano()
			if o.FirstNs == 0 {
				o.FirstNs = now
			}
			o.LastNs = now
			o.Bytes += int64(n)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				o.Err = err.Error()
			}
			break
		}
	}
	o.Seconds = time.Since(began).Seconds()
	if o.Bytes != s.N && o.Err == "" {
		o.Err = fmt.Sprintf("got %d of %d bytes", o.Bytes, s.N)
	}
	return o
}

// probe connects to the target through the proxy and reports the SOCKS5 reply and what the destination sent.
func probe(s spec) out {
	c, rep, err := socks5(s.Proxy, s.Target)
	if err != nil {
		return out{Rep: rep, Err: err.Error()}
	}
	defer c.Close()
	_, _ = io.WriteString(c, "hi\n")
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	o := out{Rep: rep, Data: strings.TrimSpace(line)}
	if err != nil {
		o.Err = err.Error()
	}
	return o
}

// udp sends Count datagrams of Size bytes and counts the echoes of that size.
func udp(s spec) out {
	target, err := netip.ParseAddrPort(s.Target)
	if err != nil {
		return out{Err: err.Error()}
	}
	var header []byte
	dest := s.Local
	if s.Via == "socks" {
		ctl, err := net.DialTimeout("tcp", s.Proxy, 5*time.Second)
		if err != nil {
			return out{Err: err.Error()}
		}
		defer ctl.Close()
		rep, err := socks5Request(ctl, 3, "0.0.0.0:0")
		if err != nil || rep != 0 {
			return out{Rep: rep, Err: fmt.Sprintf("UDP ASSOCIATE: reply %d, %v", rep, err)}
		}
		if len(boundAddr) != 6 {
			return out{Err: "UDP ASSOCIATE: bound address is not IPv4"}
		}
		ip := net.IP(boundAddr[:4])
		if ip.IsUnspecified() {
			ip = net.IPv4(127, 0, 0, 1)
		}
		dest = net.JoinHostPort(ip.String(), fmt.Sprint(binary.BigEndian.Uint16(boundAddr[4:])))
		header = append([]byte{0, 0, 0, 1}, target.Addr().AsSlice()...)
		header = binary.BigEndian.AppendUint16(header, target.Port())
	}
	c, err := net.Dial("udp4", dest)
	if err != nil {
		return out{Err: err.Error()}
	}
	defer c.Close()
	var o out
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if n-len(header) == s.Size {
				o.Got++
			}
		}
	}()
	payload := make([]byte, len(header)+s.Size)
	copy(payload, header)
	for i := len(header); i < len(payload); i++ {
		payload[i] = byte(i*31 + 7)
	}
	for range s.Count {
		if _, err := c.Write(payload); err != nil {
			o.Err = err.Error()
		} else {
			o.Sent++
		}
		time.Sleep(time.Duration(s.Gap) * time.Millisecond)
	}
	time.Sleep(time.Duration(max(s.Wait, 500)) * time.Millisecond)
	_ = c.SetReadDeadline(time.Now())
	<-done
	return o
}
