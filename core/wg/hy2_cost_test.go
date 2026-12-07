package wg

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hy2Cost is the Hysteria 2 reference row of the cost cell: the official hysteria binary (CUVEN_HYSTERIA_BIN; the
// matrix pins app/v2.14.0 built from source) as client and server, separate processes on loopback, with the client's
// UDP forwarding carrying the same paced 1280-byte UDP flood to and from an in-process sink. Its client and relay
// CPU is each process's utime+stime from /proc over the measurement window, so the harness's own sockets do not
// count. Congestion control is the documented default without bandwidth settings (BBR).
type hy2Cost struct {
	client, server *exec.Cmd
	forward        *net.UDPAddr // the client's UDP forwarding listener
	sink           *net.UDPConn // the remote end the server sends to
}

const hy2Password = "cuven-cost-cell"

func startHy2Cost(t *testing.T, binary string) *hy2Cost {
	t.Helper()
	dir := t.TempDir()
	cert, key := hy2Certificate(t, dir)
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	serverPort, forwardPort := int(freeUDPPort(t)), int(freeUDPPort(t))
	serverCfg := filepath.Join(dir, "server.yaml")
	clientCfg := filepath.Join(dir, "client.yaml")
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(serverCfg, fmt.Sprintf("listen: 127.0.0.1:%d\ntls:\n  cert: %q\n  key: %q\nauth:\n  type: password\n  password: %q\n",
		serverPort, cert, key, hy2Password))
	write(clientCfg, fmt.Sprintf("server: 127.0.0.1:%d\nauth: %q\ntls:\n  sni: cost.test\n  insecure: true\n"+
		"udpForwarding:\n  - listen: 127.0.0.1:%d\n    remote: %s\n    timeout: 600s\n",
		serverPort, hy2Password, forwardPort, sink.LocalAddr()))
	h := &hy2Cost{sink: sink, forward: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: forwardPort}}
	start := func(args ...string) *exec.Cmd {
		cmd := exec.Command(binary, args...)
		cmd.Env = append(os.Environ(), "HYSTERIA_LOG_LEVEL=error")
		var log bytes.Buffer
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if t.Failed() {
				t.Logf("hysteria %s: %s", args[0], log.String())
			}
		})
		return cmd
	}
	h.server = start("server", "-c", serverCfg)
	time.Sleep(300 * time.Millisecond)
	h.client = start("client", "-c", clientCfg)
	// Ready when a datagram crosses.
	probe, err := net.DialUDP("udp4", nil, h.forward)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	buf := make([]byte, 2048)
	for deadline := time.Now().Add(10 * time.Second); ; {
		_, _ = probe.Write([]byte("ready"))
		_ = sink.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := sink.ReadFromUDP(buf); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hysteria UDP forwarding did not come up")
		}
	}
	_ = sink.SetReadDeadline(time.Time{})
	return h
}

// run offers rate bits per second of 1280-byte datagrams for warm+measure in one direction and returns the client's
// and the server's CPU over the window, the delivered Mbit/s and the loss.
func (h *hy2Cost) run(t *testing.T, up bool, rate int, warm, measure time.Duration) (client, server time.Duration, mbit, lossPct, seconds float64) {
	t.Helper()
	local, err := net.DialUDP("udp4", nil, h.forward)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	_ = local.SetReadBuffer(8 << 20)
	_ = h.sink.SetReadBuffer(8 << 20)
	// The sender and receiver of this direction. Downstream, the sink learns the server's outbound address from a
	// hello the client side sends, and floods back to it.
	var send func([]byte) error
	var recv func([]byte) (int, error)
	if up {
		send = func(b []byte) error { _, err := local.Write(b); return err }
		recv = func(b []byte) (int, error) { n, _, err := h.sink.ReadFromUDP(b); return n, err }
	} else {
		buf := make([]byte, 2048)
		var back *net.UDPAddr
		for deadline := time.Now().Add(5 * time.Second); back == nil; {
			_, _ = local.Write([]byte("hello"))
			_ = h.sink.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, from, err := h.sink.ReadFromUDP(buf); err == nil {
				back = from
			}
			if time.Now().After(deadline) {
				t.Fatal("hysteria: no hello reached the sink")
			}
		}
		_ = h.sink.SetReadDeadline(time.Time{})
		send = func(b []byte) error { _, err := h.sink.WriteToUDP(b, back); return err }
		recv = func(b []byte) (int, error) { n, err := local.Read(b); return n, err }
	}

	var counting atomic.Bool
	var got, gotBytes atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Go(func() {
		buf := make([]byte, 2048)
		for {
			n, err := recv(buf)
			if err != nil {
				return
			}
			if n == 1280 && counting.Load() {
				got.Add(1)
				gotBytes.Add(int64(n))
			}
		}
	})
	var sent atomic.Int64
	wg.Go(func() {
		payload := make([]byte, 1280)
		started := time.Now()
		var paced int64
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			// At most one tick's worth (capped) per tick, so an unpaced calibration still sees stop.
			for burst := 0; burst < 4096 && float64(paced) < time.Since(started).Seconds()*float64(rate)/8; burst++ {
				if send(payload) == nil && counting.Load() {
					sent.Add(1)
				}
				paced += int64(len(payload))
			}
		}
	})
	time.Sleep(warm)
	c0, s0 := procCPU(h.client.Process.Pid), procCPU(h.server.Process.Pid)
	counting.Store(true)
	begin := time.Now()
	time.Sleep(measure)
	counting.Store(false)
	window := time.Since(begin)
	c1, s1 := procCPU(h.client.Process.Pid), procCPU(h.server.Process.Pid)
	close(stop)
	time.Sleep(100 * time.Millisecond)
	_ = h.sink.SetReadDeadline(time.Now())
	_ = local.SetReadDeadline(time.Now())
	wg.Wait()
	_ = h.sink.SetReadDeadline(time.Time{})
	seconds = window.Seconds()
	mbit = float64(gotBytes.Load()) * 8 / seconds / 1e6
	if s := sent.Load(); s > 0 {
		lossPct = 100 * (1 - float64(got.Load())/float64(s))
	}
	return c1 - c0, s1 - s0, mbit, lossPct, seconds
}

// procCPU is a process's user plus system CPU time from /proc (all threads).
func procCPU(pid int) time.Duration {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+2:]) // fields from 3 (state) on
	utime, _ := strconv.ParseInt(fields[11], 10, 64)
	stime, _ := strconv.ParseInt(fields[12], 10, 64)
	const ticks = 100 // USER_HZ on Linux
	return time.Duration(utime+stime) * time.Second / ticks
}

func hy2Certificate(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cost.test"}, DNSNames: []string{"cost.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
