package romecost

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

// The origin's protocol: op ('D' download, 'U' upload), a uint64 size and a uint64 rate in bit/s (0: unpaced).
// Download: the origin sends size bytes at the rate and closes. Upload: it reads size bytes, answers one byte.
const (
	opDownload = 'D'
	opUpload   = 'U'
)

var chunk = func() []byte {
	b := make([]byte, 256<<10)
	_, _ = rand.Read(b)
	return b
}()

func startOrigin(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveOrigin(c)
		}
	}()
	return ln.Addr().String()
}

func serveOrigin(c net.Conn) {
	defer c.Close()
	var hdr [17]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	size := int64(binary.BigEndian.Uint64(hdr[1:]))
	rate := int64(binary.BigEndian.Uint64(hdr[9:]))
	switch hdr[0] {
	case opDownload:
		_ = send(c, size, rate)
	case opUpload:
		if _, err := io.CopyN(io.Discard, c, size); err == nil {
			_, _ = c.Write([]byte{1})
		}
	}
}

// send writes size bytes to w at rate bit/s (0: unpaced; 16 KiB writes when paced).
// upWrite is ROMECOST_UP_WRITE: the largest write of an upload (0: up to 16 KiB paced, 256 KiB unpaced). The
// product client writes what the netstack's TCP read returns, about one 1240-byte segment at a time at 20 Mbit/s,
// and each write is one HTTP/3 DATA frame for the relay to parse; 1240 reproduces that.
var upWrite, _ = strconv.ParseInt(os.Getenv("ROMECOST_UP_WRITE"), 10, 64)

func send(w io.Writer, size, rate int64) error {
	start, sent := time.Now(), int64(0)
	for sent < size {
		n := min(size-sent, int64(len(chunk)))
		if upWrite > 0 {
			n = min(n, upWrite)
		}
		if rate > 0 {
			n = min(n, 16<<10)
			if d := time.Duration(float64(sent*8) / float64(rate) * float64(time.Second)); d > time.Since(start) {
				time.Sleep(d - time.Since(start))
			}
		}
		if _, err := w.Write(chunk[:n]); err != nil {
			return err
		}
		sent += n
	}
	return nil
}

// job is one cell's transfer: flows concurrent transfers of size bytes each, at rate bit/s each.
type job struct {
	op          byte
	size, rate  int64
	flows       int
	origin      string
	dialTimeout time.Duration
}

func (j job) String() string {
	return fmt.Sprintf("%c %s %d %d %d", j.op, j.origin, j.size, j.rate, j.flows)
}

func parseJob(s string) (job, error) {
	var j job
	var op string
	_, err := fmt.Sscanf(s, "%s %s %d %d %d", &op, &j.origin, &j.size, &j.rate, &j.flows)
	if err != nil || len(op) != 1 {
		return j, fmt.Errorf("job %q: %v", s, err)
	}
	j.op = op[0]
	return j, nil
}

// run runs j over connections from dial.
func (j job) run(dial func(ctx context.Context, address string) (net.Conn, error)) error {
	var wg sync.WaitGroup
	errs := make(chan error, j.flows)
	for range j.flows {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- j.one(dial)
		}()
	}
	wg.Wait()
	close(errs)
	var all []error
	for err := range errs {
		all = append(all, err)
	}
	return errors.Join(all...)
}

func (j job) one(dial func(ctx context.Context, address string) (net.Conn, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := dial(ctx, j.origin)
	if err != nil {
		return err
	}
	defer c.Close()
	var hdr [17]byte
	hdr[0] = j.op
	binary.BigEndian.PutUint64(hdr[1:], uint64(j.size))
	binary.BigEndian.PutUint64(hdr[9:], uint64(j.rate))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	if j.op == opDownload {
		n, err := io.Copy(io.Discard, c)
		if err == nil && n != j.size {
			err = fmt.Errorf("download: %d of %d bytes", n, j.size)
		}
		return err
	}
	if err := send(c, j.size, j.rate); err != nil {
		return err
	}
	var ack [1]byte
	_, err = io.ReadFull(c, ack[:])
	return err
}

// TestRole is a child process's role (ROMECOST_ROLE): the Rome relay or the Rome client. It answers on stdout and
// ends when stdin closes.
func TestRole(t *testing.T) {
	role := os.Getenv("ROMECOST_ROLE")
	if role == "" {
		t.Skip("a child process's role (ROMECOST_ROLE)")
	}
	if dir := os.Getenv("ROMECOST_PROFILE"); dir != "" {
		f, err := os.Create(filepath.Join(dir, role+".cpu.pprof"))
		if err != nil {
			t.Fatal(err)
		}
		_ = pprof.StartCPUProfile(f)
		stopPeak := peakHeap(filepath.Join(dir, role+".peakheap.pprof"))
		defer stopPeak()
		defer func() {
			pprof.StopCPUProfile()
			f.Close()
			if h, err := os.Create(filepath.Join(dir, role+".heap.pprof")); err == nil {
				_ = pprof.Lookup("allocs").WriteTo(h, 0)
				h.Close()
			}
		}()
	}
	exp.Set(os.Getenv("ROMECOST_EXP")) // client and relay alike, as the lab's rows set both
	in := bufio.NewScanner(os.Stdin)
	switch role {
	case "relay":
		cuventransport.RomeProcessExperiments() // gc-relay, as the relay's flags apply it
		opts := rometest.Options{Resume: true, EarlyData: true}
		cc := os.Getenv("ROMECOST_RELAY_CC")                                  // the relay's -rome-quic-cc (bbrq by default)
		sessionKB, _ := strconv.Atoi(os.Getenv("ROMECOST_RESUME_SESSION_KB")) // -rome-resume-session-kb (32768)
		opts.Configure = func(o *cuventransport.RomeOptions) {
			if cc != "" {
				o.QUICSender = cc
			}
			if sessionKB > 0 {
				o.ResumeSessionBuffer = sessionKB << 10
			}
		}
		r := rometest.Start(t, opts)
		enc, err := r.NewUser(t, "").Encode()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY", enc)
		for in.Scan() {
		}
	case "client":
		link, err := rome.ParseLink(os.Getenv("ROMECOST_LINK"))
		if err != nil {
			t.Fatal(err)
		}
		s := romeclient.New(romeclient.Config{Link: link, AllowEarly: true, Tickets: romeclient.NewTicketStore(link)})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		fmt.Println("READY")
		for in.Scan() {
			j, err := parseJob(in.Text())
			if err == nil {
				err = j.run(s.OpenTCP)
			}
			fmt.Println("DONE", errText(err))
		}
	default:
		t.Fatalf("role %q", role)
	}
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return strings.ReplaceAll(err.Error(), "\n", "; ")
}

// proc is a child process measured through /proc.
type proc struct {
	name  string
	cmd   *exec.Cmd
	stdin io.WriteCloser
	lines chan string
}

func startProc(t *testing.T, name string, cmd *exec.Cmd) *proc {
	t.Helper()
	p := &proc{name: name, cmd: cmd, lines: make(chan string, 64)}
	var err error
	if p.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = &prefixWriter{t: t, name: name}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			p.lines <- sc.Text()
		}
		close(p.lines)
	}()
	t.Cleanup(func() {
		p.stdin.Close() // a role ends on stdin's close (and writes its profiles); hysteria on SIGINT
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		for i, stop := range []func(){func() {}, func() { _ = cmd.Process.Signal(os.Interrupt) }, func() { _ = cmd.Process.Kill() }} {
			stop()
			select {
			case <-done:
				return
			case <-time.After(time.Duration(3+7*i) * time.Second):
			}
		}
		<-done
	})
	return p
}

// expect waits for a line starting with prefix and returns the rest.
func (p *proc) expect(t *testing.T, prefix string, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case l, ok := <-p.lines:
			if !ok {
				t.Fatalf("%s ended before %q", p.name, prefix)
			}
			if rest, ok := strings.CutPrefix(l, prefix); ok {
				return strings.TrimSpace(rest)
			}
		case <-deadline:
			t.Fatalf("%s: no %q within %v", p.name, prefix, timeout)
		}
	}
}

// cpu is the process's CPU time so far (user + system).
func (p *proc) cpu(t *testing.T) time.Duration {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	u, _ := strconv.ParseInt(f[11], 10, 64)
	s, _ := strconv.ParseInt(f[12], 10, 64)
	return time.Duration(u+s) * time.Second / 100 // USER_HZ
}

// syscalls is the process's read and write system calls so far (/proc/pid/io: syscr, syscw).
func (p *proc) syscalls(t *testing.T) (r, w int64) {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", p.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ":")
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		switch k {
		case "syscr":
			r = n
		case "syscw":
			w = n
		}
	}
	return r, w
}

// mem is the process's peak and current resident memory in MiB (VmHWM, VmRSS).
func (p *proc) mem(t *testing.T) (peak, now float64) {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", p.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ":")
		kb, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 64)
		switch k {
		case "VmHWM":
			peak = kb / 1024
		case "VmRSS":
			now = kb / 1024
		}
	}
	return peak, now
}

type prefixWriter struct {
	t    *testing.T
	name string
}

func (w *prefixWriter) Write(b []byte) (int, error) {
	if testing.Verbose() {
		for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			fmt.Fprintf(os.Stderr, "[%s] %s\n", w.name, l)
		}
	}
	return len(b), nil
}

// system is one protocol's server and client processes and how a job runs through them.
type system struct {
	server, client *proc
	run            func(t *testing.T, j job) error
}

func startRome(t *testing.T) *system {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := func(role string, env ...string) *exec.Cmd {
		cmd := exec.Command(self, "-test.run", "^TestRole$", "-test.count=1")
		cmd.Env = append(append(os.Environ(), "ROMECOST_ROLE="+role, "CUVEN_ROMECOST="), env...)
		return cmd
	}
	server := startProc(t, "rome-relay", child("relay"))
	link := server.expect(t, "READY", 30*time.Second)
	if delay > 0 {
		l, err := rome.ParseLink(link)
		if err != nil {
			t.Fatal(err)
		}
		l.Port = uint16(delayProxy(t, int(l.Port)))
		if link, err = l.Encode(); err != nil {
			t.Fatal(err)
		}
	}
	client := startProc(t, "rome-client", child("client", "ROMECOST_LINK="+link))
	client.expect(t, "READY", 30*time.Second)
	return &system{server: server, client: client, run: func(t *testing.T, j job) error {
		if _, err := fmt.Fprintln(client.stdin, j.String()); err != nil {
			return err
		}
		if r := client.expect(t, "DONE", 10*time.Minute); r != "ok" {
			return errors.New(r)
		}
		return nil
	}}
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// writeCert writes a self-signed certificate for rometest.ServerName and its key, PEM.
func writeCert(t *testing.T, dir string) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{rometest.ServerName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_ = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	return cert, key
}

func startHY2(t *testing.T, bin string) *system {
	dir := t.TempDir()
	cert, key := writeCert(t, dir)
	port, socks := freePort(t, "udp"), freePort(t, "tcp")
	sc := filepath.Join(dir, "server.yaml")
	cc := filepath.Join(dir, "client.yaml")
	_ = os.WriteFile(sc, fmt.Appendf(nil, "listen: 127.0.0.1:%d\ntls:\n  cert: %s\n  key: %s\nauth:\n  type: password\n  password: romecost\n", port, cert, key), 0o600)
	front := port
	if delay > 0 {
		front = delayProxy(t, port)
	}
	_ = os.WriteFile(cc, fmt.Appendf(nil, "server: 127.0.0.1:%d\nauth: romecost\ntls:\n  sni: %s\n  insecure: true\nsocks5:\n  listen: 127.0.0.1:%d\n", front, rometest.ServerName, socks), 0o600)
	server := startProc(t, "hy2-server", exec.Command(bin, "server", "-c", sc, "--disable-update-check"))
	time.Sleep(300 * time.Millisecond)
	clientBin := bin
	if b := os.Getenv("HYSTERIA_CLIENT_BIN"); b != "" {
		clientBin = b // a build without -tags pprof: only one process can hold pprof's :6060
	}
	client := startProc(t, "hy2-client", exec.Command(clientBin, "client", "-c", cc, "--disable-update-check"))
	proxy := fmt.Sprintf("127.0.0.1:%d", socks)
	dial := func(ctx context.Context, address string) (net.Conn, error) { return dialSOCKS(ctx, proxy, address) }
	sys := &system{server: server, client: client, run: func(t *testing.T, j job) error { return j.run(dial) }}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.Dial("tcp4", proxy)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hysteria's SOCKS5 port did not open")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return sys
}

// dialSOCKS connects to address (an IPv4 ip:port) through a SOCKS5 proxy without authentication.
func dialSOCKS(ctx context.Context, proxy, address string) (net.Conn, error) {
	host, ps, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(ps)
	ip := net.ParseIP(host).To4()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", proxy)
	if err != nil {
		return nil, err
	}
	req := []byte{5, 1, 0, 5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	var rsp [12]byte
	if _, err := io.ReadFull(c, rsp[:]); err != nil || rsp[1] != 0 || rsp[3] != 0 {
		c.Close()
		return nil, fmt.Errorf("socks5: %v %v", rsp, err)
	}
	return c, nil
}

// cell is one measurement: a job (nil: idle) and how long to stay idle.
type cell struct {
	name string
	op   byte
	size int64
	rate int64
	n    int
	idle time.Duration

	optional bool // runs only when ROMECOST_CELLS names it
}

var cells = []cell{
	{name: "dl20", op: opDownload, size: 25 << 20, rate: 20_000_000, n: 1},
	{name: "dlmax", op: opDownload, size: 1 << 30, n: 1},
	// dl150: a download paced at 150 Mbit/s, so that both servers' peak memory is compared at the same rate (dlmax's
	// rate is whatever each reaches). Only when named in ROMECOST_CELLS.
	{name: "dl150", op: opDownload, size: 512 << 20, rate: 150_000_000, n: 1, optional: true},
	{name: "ul20", op: opUpload, size: 25 << 20, rate: 20_000_000, n: 1},
	{name: "ulmax", op: opUpload, size: 512 << 20, n: 1},
	{name: "idle", idle: 10 * time.Second},
	{name: "flows10", op: opDownload, size: 64 << 20, n: 10},
}

func chosen(env, name string) bool {
	v := os.Getenv(env)
	return v == "" || strings.Contains(","+v+",", ","+name+",")
}

// TestCost measures every chosen cell for every chosen system, each cell in fresh processes.
func TestCost(t *testing.T) {
	if os.Getenv("CUVEN_ROMECOST") != "1" {
		t.Skip("CUVEN_ROMECOST=1 runs the cost measurement")
	}
	delay, _ = time.ParseDuration(os.Getenv("ROMECOST_DELAY"))
	origin := startOrigin(t)
	runs, scale := 1, int64(1)
	if n, err := strconv.ParseInt(os.Getenv("ROMECOST_SCALE"), 10, 64); err == nil && n > 0 {
		scale = n // longer transfers: more profile samples
	}
	if n, err := strconv.Atoi(os.Getenv("ROMECOST_RUNS")); err == nil && n > 0 {
		runs = n
	}
	systems := map[string]func(*testing.T) *system{"rome": startRome}
	if bin := os.Getenv("HYSTERIA_BIN"); bin != "" {
		systems["hy2"] = func(t *testing.T) *system { return startHY2(t, bin) }
	}
	for _, name := range []string{"rome", "hy2"} {
		start, ok := systems[name]
		if !ok || !chosen("ROMECOST_SYSTEMS", name) {
			continue
		}
		for _, c := range cells {
			if !chosen("ROMECOST_CELLS", c.name) || c.optional && os.Getenv("ROMECOST_CELLS") == "" {
				continue
			}
			var sums [6][]float64 // server s/GB, client s/GB, server peak, client peak, server CPU s, client CPU s
			for run := range runs {
				t.Run(fmt.Sprintf("%s/%s/%d", name, c.name, run), func(t *testing.T) {
					sys := start(t)
					warm := job{op: opDownload, size: 1 << 20, flows: 1, origin: origin}
					if err := sys.run(t, warm); err != nil {
						t.Fatalf("warm-up: %v", err)
					}
					s0, c0, w0 := sys.server.cpu(t), sys.client.cpu(t), time.Now()
					r0, w0s := sys.server.syscalls(t)
					stopTrace := traceSyscalls(t, sys.server, fmt.Sprintf("%s-%s-%d", name, c.name, run))
					stopHY2Profile := func() {}
					// An unpaced cell's length is unknown: ROMECOST_HY2_PROFILE_SECONDS profiles its first seconds.
					fixed, _ := strconv.Atoi(os.Getenv("ROMECOST_HY2_PROFILE_SECONDS"))
					if dir := os.Getenv("ROMECOST_PROFILE"); dir != "" && name == "hy2" && (c.rate > 0 || fixed > 0) {
						seconds := fixed
						if c.rate > 0 {
							seconds = int(float64(c.size*scale*8)/float64(c.rate)) - 1
						}
						stopHY2Profile = fetchHY2Profile(t, filepath.Join(dir, fmt.Sprintf("hy2-server-%s-%d.cpu.pprof", c.name, run)), seconds)
					}
					var bytes int64
					if c.idle > 0 {
						time.Sleep(c.idle)
					} else {
						j := job{op: c.op, size: c.size * scale, rate: c.rate, flows: c.n, origin: origin}
						if err := sys.run(t, j); err != nil {
							t.Fatalf("%s: %v", c.name, err)
						}
						bytes = c.size * scale * int64(c.n)
					}
					wall := time.Since(w0)
					s1, c1 := sys.server.cpu(t), sys.client.cpu(t)
					stopHY2Profile()
					r1, w1s := sys.server.syscalls(t)
					stopTrace()
					sp, sn := sys.server.mem(t)
					cp, cn := sys.client.mem(t)
					line := fmt.Sprintf("run %s %s %d: server peak %.1f MiB (now %.1f), client peak %.1f MiB (now %.1f); server CPU %v, client CPU %v over %v; server syscalls read %d write %d",
						name, c.name, run, sp, sn, cp, cn, s1-s0, c1-c0, wall.Round(time.Millisecond), r1-r0, w1s-w0s)
					sums[2], sums[3] = append(sums[2], sp), append(sums[3], cp)
					sums[4], sums[5] = append(sums[4], (s1-s0).Seconds()), append(sums[5], (c1-c0).Seconds())
					if bytes > 0 {
						gb := float64(bytes) / 1e9
						sums[0], sums[1] = append(sums[0], (s1-s0).Seconds()/gb), append(sums[1], (c1-c0).Seconds()/gb)
						line += fmt.Sprintf("; per GB server %.1f s, client %.1f s; %.0f Mbit/s", (s1-s0).Seconds()/gb,
							(c1-c0).Seconds()/gb, float64(bytes*8)/wall.Seconds()/1e6)
					}
					t.Log(line)
				})
			}
			t.Logf("COST %s %s (n=%d): server CPU/GB %s s, client CPU/GB %s s; server peak %s MiB, client peak %s MiB; server CPU %s s, client CPU %s s",
				name, c.name, len(sums[2]), stat(sums[0]), stat(sums[1]), stat(sums[2]), stat(sums[3]), stat(sums[4]), stat(sums[5]))
		}
	}
}

// fetchHY2Profile fetches the hysteria server's CPU profile over the next seconds (a hysteria built with -tags pprof
// serves it on :6060; HYSTERIA_CLIENT_BIN then names a build without it for the client) into path; the returned
// function waits for it. A server without pprof leaves no file and a log line.
func fetchHY2Profile(t *testing.T, path string, seconds int) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		rsp, err := http.Get(fmt.Sprintf("http://127.0.0.1:6060/debug/pprof/profile?seconds=%d", max(1, seconds)))
		if err != nil {
			t.Logf("hy2 server profile: %v", err)
			return
		}
		defer rsp.Body.Close()
		if rsp.StatusCode != http.StatusOK {
			t.Logf("hy2 server profile: %s", rsp.Status)
			return
		}
		f, err := os.Create(path)
		if err != nil {
			t.Logf("hy2 server profile: %v", err)
			return
		}
		defer f.Close()
		_, _ = io.Copy(f, rsp.Body)
	}()
	return func() { <-done }
}

// stat is xs's mean and range ("-" when empty).
func stat(xs []float64) string {
	if len(xs) == 0 {
		return "-"
	}
	sum, lo, hi := 0.0, xs[0], xs[0]
	for _, x := range xs {
		sum += x
		lo, hi = min(lo, x), max(hi, x)
	}
	return fmt.Sprintf("%.2f [%.2f–%.2f]", sum/float64(len(xs)), lo, hi)
}

// delay is ROMECOST_DELAY: each way's delay through delayProxy (0: none).
var delay time.Duration

// delayProxy forwards UDP between one client and 127.0.0.1:port, every packet delay late each way, and returns the
// port it listens on.
func delayProxy(t *testing.T, port int) int {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	_ = front.SetReadBuffer(8 << 20)
	_ = back.SetReadBuffer(8 << 20)
	type pkt struct {
		at time.Time
		b  []byte
	}
	var client atomic.Pointer[net.UDPAddr]
	var counts [2][3]atomic.Int64 // [up, down][packets, bytes, largest]
	var hist [2][4]atomic.Int64   // [up, down][<100, <1000, <1400, ≥1400 bytes]
	var tiny [2][100]atomic.Int64 // [up, down][size] below 100 bytes
	t.Cleanup(func() {
		t.Logf("proxy: up %d packets %d B (largest %d), down %d packets %d B (largest %d)", counts[0][0].Load(),
			counts[0][1].Load(), counts[0][2].Load(), counts[1][0].Load(), counts[1][1].Load(), counts[1][2].Load())
		t.Logf("proxy sizes <100/<1000/<1400/≥1400: up %d/%d/%d/%d, down %d/%d/%d/%d", hist[0][0].Load(), hist[0][1].Load(),
			hist[0][2].Load(), hist[0][3].Load(), hist[1][0].Load(), hist[1][1].Load(), hist[1][2].Load(), hist[1][3].Load())
		for d, name := range []string{"up", "down"} {
			var parts []string
			for n := range tiny[d] {
				if c := tiny[d][n].Load(); c > 20 {
					parts = append(parts, fmt.Sprintf("%d B×%d", n, c))
				}
			}
			t.Logf("proxy tiny %s: %s", name, strings.Join(parts, ", "))
		}
	})
	dir := 0
	pipe := func(read func([]byte) (int, error), write func([]byte) error) {
		c, h, tn := &counts[dir], &hist[dir], &tiny[dir]
		dir++
		q := make(chan pkt, 1<<16)
		go func() {
			for p := range q {
				if d := time.Until(p.at); d > 0 {
					time.Sleep(d)
				}
				_ = write(p.b)
			}
		}()
		go func() {
			defer close(q)
			for {
				b := make([]byte, 2048)
				n, err := read(b)
				if err != nil {
					return
				}
				c[0].Add(1)
				c[1].Add(int64(n))
				switch {
				case n < 100:
					h[0].Add(1)
					tn[n].Add(1)
				case n < 1000:
					h[1].Add(1)
				case n < 1400:
					h[2].Add(1)
				default:
					h[3].Add(1)
				}
				if int64(n) > c[2].Load() {
					c[2].Store(int64(n))
				}
				q <- pkt{time.Now().Add(delay), b[:n]}
			}
		}()
	}
	pipe(func(b []byte) (int, error) {
		n, a, err := front.ReadFromUDP(b)
		if err == nil {
			client.Store(a)
		}
		return n, err
	}, func(b []byte) error { _, err := back.Write(b); return err })
	pipe(back.Read, func(b []byte) error {
		if a := client.Load(); a != nil {
			_, err := front.WriteToUDP(b, a)
			return err
		}
		return nil
	})
	return front.LocalAddr().(*net.UDPAddr).Port
}

// peakHeap writes the in-use heap profile to path each time the live heap reaches a new high (polled every 100 ms,
// profiling only): what holds the memory at the process's peak. The returned func stops it.
func peakHeap(path string) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var high uint64
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > high+high/20 {
				high = m.HeapAlloc
				runtime.GC() // the profile shows the heap as of the last GC
				if f, err := os.Create(path); err == nil {
					_ = pprof.Lookup("heap").WriteTo(f, 0)
					f.Close()
				}
			}
		}
	}()
	return func() { close(stop); <-done }
}

// traceSyscalls counts p's system calls (strace -c -f) into ROMECOST_STRACE/name.strace until the returned func
// runs; nothing without ROMECOST_STRACE. Tracing slows the process: its CPU figures are then not comparable.
func traceSyscalls(t *testing.T, p *proc, name string) func() {
	dir := os.Getenv("ROMECOST_STRACE")
	if dir == "" {
		return func() {}
	}
	cmd := exec.Command("strace", "-c", "-f", "-p", strconv.Itoa(p.cmd.Process.Pid), "-o", filepath.Join(dir, name+".strace"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	return func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	}
}
