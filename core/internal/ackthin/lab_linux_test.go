//go:build linux && ackthinlab

package ackthin

// The Linux-kernel arm of D14-P7's oracle (X8): a real Linux TCP sender (CUBIC or BBR) and a real Linux receiver,
// in two network namespaces joined by two TUN devices and an emulated path, with the receiver's outbound packets
// batched as iOS's packet flow and the engine's WriteBatch batch them and thinned, or not, before the uplink.
//
// It needs root, iproute2 and iperf3, and runs only with the build tag:
//
//	cd core && go test -tags ackthinlab -run TestLinuxLab -count=1 -v -timeout 0 ./internal/ackthin
//
// CUVEN_ACKTHIN_RUNS sets the pairs per cell (default 3), CUVEN_ACKTHIN_SECONDS the iperf3 time (default 8).

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	labClient = "10.77.0.1"
	labServer = "10.77.0.2"
	labMTU    = 1280
)

type labCell struct {
	name     string
	rtt      time.Duration
	upRate   int // bit/s; 0 is unlimited
	downRate int
	// service is the time the emulated extension spends on each batch it takes: packets that arrive meanwhile form
	// the next batch, as they do in front of NEPacketTunnelFlow.readPackets.
	service time.Duration
}

func labRun(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func labNamespaces(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"ip", "iperf3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, ns := range []string{"ackcli", "acksrv"} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		labRun(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
		labRun(t, "ip", "-n", ns, "link", "set", "lo", "up")
		labRun(t, "ip", "-n", ns, "tuntap", "add", "dev", "tun0", "mode", "tun")
		labRun(t, "ip", "-n", ns, "link", "set", "tun0", "mtu", strconv.Itoa(labMTU))
	}
	labRun(t, "ip", "-n", "ackcli", "addr", "add", labClient, "peer", labServer, "dev", "tun0")
	labRun(t, "ip", "-n", "acksrv", "addr", "add", labServer, "peer", labClient, "dev", "tun0")
	for _, ns := range []string{"ackcli", "acksrv"} {
		labRun(t, "ip", "-n", ns, "link", "set", "tun0", "up")
	}
}

// labOpenTUN attaches to tun0 inside the namespace ns.
func labOpenTUN(t *testing.T, ns string) *os.File {
	t.Helper()
	var file *os.File
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The thread is never unlocked, so it exits with the goroutine and its namespace never leaks.
		runtime.LockOSThread()
		var target int
		if target, err = unix.Open("/var/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0); err != nil {
			return
		}
		defer unix.Close(target)
		if err = unix.Setns(target, unix.CLONE_NEWNET); err != nil {
			return
		}
		var fd int
		if fd, err = unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0); err != nil {
			return
		}
		var request *unix.Ifreq
		if request, err = unix.NewIfreq("tun0"); err != nil {
			return
		}
		request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
			unix.Close(fd)
			return
		}
		file = os.NewFile(uintptr(fd), ns)
	}()
	<-done
	if err != nil {
		t.Fatalf("tun in %s: %v", ns, err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}

// labPipe is one direction of the emulated path: a rate limit with a 100 ms queue, then a delay.
type labPipe struct {
	rate      int
	delay     time.Duration
	out       *os.File
	mu        sync.Mutex
	departure time.Time
	queue     chan labPacket
	packets   atomic.Uint64
	drops     atomic.Uint64
}

type labPacket struct {
	at   time.Time
	data []byte
}

func newLabPipe(rate int, delay time.Duration, out *os.File, stop <-chan struct{}) *labPipe {
	p := &labPipe{rate: rate, delay: delay, out: out, queue: make(chan labPacket, 1<<16)}
	go p.deliver(stop)
	return p
}

func (p *labPipe) send(packet []byte) {
	p.packets.Add(1)
	now := time.Now()
	at := now
	if p.rate > 0 {
		p.mu.Lock()
		start := now
		if p.departure.After(now) {
			start = p.departure
		}
		if start.Sub(now) > 100*time.Millisecond {
			p.mu.Unlock()
			p.drops.Add(1)
			return
		}
		p.departure = start.Add(time.Duration(len(packet)) * 8 * time.Second / time.Duration(p.rate))
		at = p.departure
		p.mu.Unlock()
	}
	select {
	case p.queue <- labPacket{at: at.Add(p.delay), data: slices.Clone(packet)}:
	default:
		p.drops.Add(1)
	}
}

func (p *labPipe) deliver(stop <-chan struct{}) {
	for {
		var packet labPacket
		select {
		case <-stop:
			return
		case packet = <-p.queue:
		}
		if wait := time.Until(packet.at); wait > 0 {
			time.Sleep(wait)
		}
		_, _ = p.out.Write(packet.data)
	}
}

// labArm is one iperf3 run's path: its pipes, its batcher queue and, when thinning, its Thinner.
type labArm struct {
	up, down *labPipe
	queue    chan []byte
	thinner  *Thinner
	batches  atomic.Uint64
}

// labRig reads both TUNs for the whole test and hands packets to the current arm.
type labRig struct {
	cli, srv *os.File
	arm      atomic.Pointer[labArm]
}

func newLabRig(cli, srv *os.File) *labRig {
	rig := &labRig{cli: cli, srv: srv}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := cli.Read(buf)
			if err != nil {
				return
			}
			if arm := rig.arm.Load(); arm != nil {
				select {
				case arm.queue <- slices.Clone(buf[:n]):
				default: // the emulated packet flow is full
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := srv.Read(buf)
			if err != nil {
				return
			}
			if arm := rig.arm.Load(); arm != nil {
				arm.down.send(buf[:n])
			}
		}
	}()
	return rig
}

// start installs a new arm for cell until stop is closed. Upstream (client to server) goes through the batcher and,
// when thin is set, the Thinner.
func (rig *labRig) start(cell labCell, thin bool, stop <-chan struct{}) *labArm {
	arm := &labArm{
		up:    newLabPipe(cell.upRate, cell.rtt/2, rig.srv, stop),
		down:  newLabPipe(cell.downRate, cell.rtt/2, rig.cli, stop),
		queue: make(chan []byte, 4096),
	}
	if thin {
		arm.thinner = &Thinner{}
	}
	go func() {
		var batch [64][]byte
		for {
			select {
			case <-stop:
				return
			case batch[0] = <-arm.queue:
			}
			if cell.service > 0 {
				time.Sleep(cell.service)
			}
			n := 1
		drain:
			for n < len(batch) {
				select {
				case batch[n] = <-arm.queue:
					n++
				default:
					break drain
				}
			}
			packets := batch[:n]
			if arm.thinner != nil {
				packets = arm.thinner.Thin(packets)
			}
			arm.batches.Add(1)
			for _, packet := range packets {
				arm.up.send(packet)
			}
		}
	}()
	rig.arm.Store(arm)
	return arm
}

type labResult struct {
	goodput    float64 // Mbit/s at the receiver
	upPackets  uint64
	dropped    uint64
	batches    uint64
	retransmit int
	mb         float64
}

func labIperf(t *testing.T, rig *labRig, cell labCell, cc string, thin bool, seconds int) labResult {
	t.Helper()
	stop := make(chan struct{})
	arm := rig.start(cell, thin, stop)
	up, thinner, batches := arm.up, arm.thinner, &arm.batches
	defer func() {
		rig.arm.Store(nil)
		close(stop)
	}()
	server := exec.Command("ip", "netns", "exec", "acksrv", "iperf3", "-s", "-1", "-B", labServer)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	time.Sleep(time.Second)
	before := up.packets.Load()
	// -R: the server sends, the client receives and acknowledges: a download.
	out, err := exec.Command("ip", "netns", "exec", "ackcli", "iperf3", "-c", labServer, "-R", "-J", "-C", cc,
		"-t", strconv.Itoa(seconds), "-O", "2").Output()
	if err != nil {
		t.Fatalf("iperf3: %v\n%s", err, out)
	}
	var report struct {
		End struct {
			SumSent struct {
				Retransmits int `json:"retransmits"`
			} `json:"sum_sent"`
			SumReceived struct {
				Bytes         float64 `json:"bytes"`
				BitsPerSecond float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("iperf3 output: %v", err)
	}
	r := labResult{
		goodput:    report.End.SumReceived.BitsPerSecond / 1e6,
		upPackets:  up.packets.Load() - before,
		batches:    batches.Load(),
		retransmit: report.End.SumSent.Retransmits,
		mb:         report.End.SumReceived.Bytes / 1e6,
	}
	if thinner != nil {
		_, r.dropped = thinner.Counts()
	}
	return r
}

func labMedian(values []float64) float64 {
	sorted := slices.Clone(values)
	sort.Float64s(sorted)
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}
	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func labEnvInt(name string, fallback int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return fallback
}

func TestLinuxLab(t *testing.T) {
	labNamespaces(t)
	rig := newLabRig(labOpenTUN(t, "ackcli"), labOpenTUN(t, "acksrv"))
	runs, seconds := labEnvInt("CUVEN_ACKTHIN_RUNS", 3), labEnvInt("CUVEN_ACKTHIN_SECONDS", 8)
	cells := []labCell{
		{name: "rtt20_100mbit", rtt: 20 * time.Millisecond, upRate: 100e6, downRate: 100e6},
		{name: "rtt60_50mbit", rtt: 60 * time.Millisecond, upRate: 50e6, downRate: 50e6},
		{name: "asym_rtt60_5up_50down", rtt: 60 * time.Millisecond, upRate: 5e6, downRate: 50e6},
		{name: "rtt60_50mbit_service200us", rtt: 60 * time.Millisecond, upRate: 50e6, downRate: 50e6, service: 200 * time.Microsecond},
		{name: "asym_rtt60_5up_50down_service200us", rtt: 60 * time.Millisecond, upRate: 5e6, downRate: 50e6, service: 200 * time.Microsecond},
	}
	for _, cc := range []string{"cubic", "bbr"} {
		for _, cell := range cells {
			t.Run(cc+"/"+cell.name, func(t *testing.T) {
				var goodput, perMB, retx [2][]float64
				var batchSize [2][]float64
				for run := range runs {
					for _, thin := range []bool{run%2 == 1, run%2 == 0} {
						arm := map[bool]int{false: 0, true: 1}[thin]
						r := labIperf(t, rig, cell, cc, thin, seconds)
						goodput[arm] = append(goodput[arm], r.goodput)
						perMB[arm] = append(perMB[arm], float64(r.upPackets)/r.mb)
						retx[arm] = append(retx[arm], float64(r.retransmit))
						batchSize[arm] = append(batchSize[arm], float64(r.upPackets+r.dropped)/float64(max(r.batches, 1)))
						t.Logf("run %d thin=%v goodput %.1f Mbit/s, up packets %d (%.0f/MB), dropped %d, batches %d, retransmits %d",
							run, thin, r.goodput, r.upPackets, float64(r.upPackets)/r.mb, r.dropped, r.batches, r.retransmit)
					}
				}
				g0, g1 := labMedian(goodput[0]), labMedian(goodput[1])
				p0, p1 := labMedian(perMB[0]), labMedian(perMB[1])
				fmt.Printf("ACKTHIN-LINUX %s/%s goodput %.2f → %.2f Mbit/s (%+.1f %%); upstream packets/MB %.0f → %.0f (%+.1f %%); "+
					"retransmits %.0f → %.0f; mean batch %.1f\n", cc, cell.name, g0, g1, 100*(g1/g0-1), p0, p1, 100*(p1/p0-1),
					labMedian(retx[0]), labMedian(retx[1]), labMedian(batchSize[1]))
			})
		}
	}
}
