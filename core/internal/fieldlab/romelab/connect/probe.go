//go:build fieldlab && advlab && linux

package connect

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// probeEnv makes the test binary a cold probe: PROXY,TARGET (the SOCKS5 address and the origin's address).
const probeEnv = "ROMELAB_CONNECT_PROBE"

// ProbeResult is one probe: when the proxy's port accepted, and when the first response byte arrived (Unix ns).
type ProbeResult struct {
	Ready int64  `json:"ready"`
	First int64  `json:"first"`
	Tries int    `json:"tries"`
	Err   string `json:"err,omitempty"`
}

// RunProbeRole runs the probe when the environment asks for it, and exits. The probe is an application that wants a
// connection the moment the client can give one: it prints "up", then dials the SOCKS5 port every millisecond until
// it accepts, asks for the origin, sends the request and reads the first response byte. The stock connect cell
// instead waits for the port with a poll of 50 ms plus one ss run, which quantizes its cold figures.
func RunProbeRole() {
	spec := os.Getenv(probeEnv)
	if spec == "" {
		return
	}
	var r ProbeResult
	if err := probe(spec, &r); err != nil {
		r.Err = err.Error()
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	os.Exit(0)
}

func probe(spec string, r *ProbeResult) error {
	var proxy string
	var target netip.Addr
	for i := range spec {
		if spec[i] == ',' {
			proxy = spec[:i]
			t, err := netip.ParseAddr(spec[i+1:])
			if err != nil {
				return err
			}
			target = t
		}
	}
	fmt.Println("up")
	deadline := time.Now().Add(30 * time.Second)
	var c net.Conn
	for {
		var err error
		r.Tries++
		if c, err = net.DialTimeout("tcp", proxy, time.Second); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("proxy never listened: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	defer c.Close()
	r.Ready = time.Now().UnixNano()
	_ = c.SetDeadline(deadline)
	// SOCKS5 CONNECT, no authentication (RFC 1928), as the stock driver's.
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var hello [2]byte
	if _, err := io.ReadFull(c, hello[:]); err != nil {
		return err
	}
	if hello != [2]byte{5, 0} {
		return fmt.Errorf("socks5: method %v", hello)
	}
	a := target.As4()
	req := append([]byte{5, 1, 0, 1}, a[:]...)
	req = binary.BigEndian.AppendUint16(req, speed.OriginBase)
	if _, err := c.Write(req); err != nil {
		return err
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[1] != 0 {
		return fmt.Errorf("socks5: reply %d", rep[1])
	}
	if _, err := io.WriteString(c, "GET 1\n"); err != nil {
		return err
	}
	var one [1]byte
	if _, err := io.ReadFull(c, one[:]); err != nil {
		return err
	}
	r.First = time.Now().UnixNano()
	return nil
}

// startProbe starts a probe in the client namespace and returns once it is up; wait returns its result.
func startProbe(b *speed.Bridge, s speed.Session) (wait func() (ProbeResult, error), err error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := b.Command(b.ClientNS, self)
	cmd.Env = append(speed.CleanEnv(), probeEnv+"="+s.Proxy+","+s.Target.String())
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	rd := bufio.NewReader(out)
	if line, err := rd.ReadString('\n'); err != nil || line != "up\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("probe did not start: %q %v", line, err)
	}
	return func() (ProbeResult, error) {
		var r ProbeResult
		err := json.NewDecoder(rd).Decode(&r)
		_ = cmd.Wait()
		if err == nil && r.Err != "" {
			err = fmt.Errorf("probe: %s", r.Err)
		}
		return r, err
	}, nil
}
