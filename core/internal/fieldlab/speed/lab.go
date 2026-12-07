//go:build fieldlab && advlab && linux

package speed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// Protocol is one row of the field: it brings up its server in the server namespace and its client in the client
// namespace, and tells the driver where its SOCKS5 proxy listens (empty for a direct path) and how the server
// reaches the origin.
type Protocol interface {
	Name() string
	// Config is how the row is configured, quoted from its own documentation.
	Config() string
	Start(b *Bridge) (Session, error)
}

// Session is a protocol running over a bridge.
type Session struct {
	Proxy  string
	Target netip.Addr
	Stop   func()
	// Via is the address the origin must see the row's requests come from: the client namespace for Direct, the
	// tunnel's client address for tunnels, the proxy server's address for proxies. A session whose requests arrive
	// any other way (a client that silently went direct, say through NO_PROXY) is refused before any measurement.
	Via netip.Addr
	// RestartClient stops the client, calls beforeStart (when non-nil) once the old client is gone, and starts a
	// fresh one (no session state carried over), returning the time from launch to ready; nil for a row with no
	// client (Direct). The harness arms the bridge's first-packet timestamp in beforeStart, so the old client's
	// last packets are not taken for the new one's first.
	RestartClient func(beforeStart func()) (time.Duration, error)
}

// Direct is the path without any protocol: the driver connects to the origin across the bridge.
type Direct struct{}

func (Direct) Name() string   { return "direct" }
func (Direct) Config() string { return "no tunnel: kernel TCP across the emulated path" }
func (Direct) Start(*Bridge) (Session, error) {
	return Session{Target: ServerAddr, Stop: func() {}, Via: ClientAddr}, nil
}

// self is the test binary, re-executed for the roles.
func self() string {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return p
}

// StartOrigin runs the origin in the server namespace, sending with sender (reno, cubic, bbr; empty: the
// namespace default), and waits until it listens.
func StartOrigin(b *Bridge, sender string) (stop func(), err error) {
	cmd := b.Command(b.ServerNS, self())
	cmd.Env = append(CleanEnv(), roleEnv+"=origin", "FIELDLAB_SPEED_SENDER="+sender)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop = func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	ready := make(chan bool, 1)
	go func() {
		line, _ := bufio.NewReader(out).ReadString('\n')
		ready <- strings.TrimSpace(line) == "ready"
	}()
	select {
	case ok := <-ready:
		if !ok {
			stop()
			return nil, fmt.Errorf("origin did not start")
		}
	case <-time.After(10 * time.Second):
		stop()
		return nil, fmt.Errorf("origin start timed out")
	}
	return stop, nil
}

// Run runs job once through s, in the client namespace.
func Run(b *Bridge, s Session, job Job) (Result, error) {
	job.Proxy, job.Target = s.Proxy, s.Target
	spec, err := json.Marshal(job)
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), job.Deadline+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", b.ClientNS, self())
	cmd.Env = append(CleanEnv(), roleEnv+"=driver", "FIELDLAB_SPEED_JOB="+string(spec))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return Result{}, fmt.Errorf("driver: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	var r Result
	if err := json.Unmarshal(out, &r); err != nil {
		return Result{}, fmt.Errorf("driver output %q: %v", out, err)
	}
	if r.Err != "" {
		return r, fmt.Errorf("%s", r.Err)
	}
	return r, nil
}

// Summary is n measurements of one cell. Failed runs are censored, not dropped: in the quantiles they count as
// never finishing (+Inf for times, 0 for rates), so a row that sometimes fails cannot look better for it. The mean
// and its 95 % interval are over the completed runs only, and a cell with any failure supports no lead claim.
type Summary struct {
	N            int // completed runs
	Failed       int
	Mean, Lo, Hi float64 // mean of completed runs and its 95 % interval (Student's t); NaN interval when N < 2
	P50, P95     float64
	Min, Max     float64
	Unit         string
	// HigherIsBetter says which way a failure is censored.
	HigherIsBetter bool
}

// Summarize is the summary of values; failed counts the runs that produced none. higherIsBetter is true for rates.
func Summarize(values []float64, failed int, unit string, higherIsBetter bool) Summary {
	s := Summary{N: len(values), Failed: failed, Unit: unit, HigherIsBetter: higherIsBetter}
	if len(values) == 0 {
		return s
	}
	v := slices.Clone(values)
	slices.Sort(v)
	var sum float64
	for _, x := range v {
		sum += x
	}
	s.Mean = sum / float64(len(v))
	s.Min, s.Max = v[0], v[len(v)-1]
	censored := slices.Clone(v)
	for range failed {
		if higherIsBetter {
			censored = append(censored, 0)
		} else {
			censored = append(censored, math.Inf(1))
		}
	}
	slices.Sort(censored)
	s.P50, s.P95 = quantile(censored, 0.5), quantile(censored, 0.95)
	if len(v) > 1 {
		var ss float64
		for _, x := range v {
			ss += (x - s.Mean) * (x - s.Mean)
		}
		half := tCrit95(len(v)-1) * math.Sqrt(ss/float64(len(v)-1)) / math.Sqrt(float64(len(v)))
		s.Lo, s.Hi = s.Mean-half, s.Mean+half
	} else {
		s.Lo, s.Hi = math.NaN(), math.NaN()
	}
	return s
}

// quantile is the linear-interpolation quantile (type 7) of sorted v.
func quantile(v []float64, q float64) float64 {
	pos := q * float64(len(v)-1)
	i := int(pos)
	if i+1 >= len(v) {
		return v[len(v)-1]
	}
	if math.IsInf(v[i+1], 1) {
		if pos == float64(i) {
			return v[i]
		}
		return math.Inf(1)
	}
	return v[i] + (pos-float64(i))*(v[i+1]-v[i])
}

// tCrit95 is the two-sided 95 % critical value of Student's t with df degrees of freedom.
func tCrit95(df int) float64 {
	table := []float64{0, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
		2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
		2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042}
	if df < len(table) {
		return table[df]
	}
	return 1.96 + 2.4/float64(df) // within 0.002 of the exact value above df = 30
}

// Fmt renders a summary for a table: "p50 / p95 (mean [lo, hi], n)".
func (s Summary) Fmt(scale float64, digits int) string {
	if s.N == 0 {
		return fmt.Sprintf("failed (%d)", s.Failed)
	}
	f := func(x float64) string {
		switch {
		case math.IsInf(x, 1):
			return "∞"
		case math.IsNaN(x):
			return "—"
		}
		return fmt.Sprintf("%.*f", digits, x*scale)
	}
	failed := ""
	if s.Failed > 0 {
		failed = fmt.Sprintf(", **%d failed: no lead claim**", s.Failed)
	}
	return fmt.Sprintf("%s / %s (%s [%s, %s], n=%d%s)", f(s.P50), f(s.P95), f(s.Mean), f(s.Lo), f(s.Hi), s.N, failed)
}

// checkTools fails early when the container lacks what the bridge needs.
func checkTools() error {
	for _, tool := range []string{"ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s not installed (apt-get install iproute2)", tool)
		}
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("the speed cells need root (netns and TUN)")
	}
	return nil
}

// CleanEnv is the environment every lab process starts with: PATH and HOME only. The session containers set proxy
// variables (HTTPS_PROXY, NO_PROXY covering the lab's 10.x addresses), which tools and Go's ProxyFromEnvironment
// would otherwise apply, silently sending a row's traffic another way.
func CleanEnv() []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
}

// CheckVia confirms that s's requests reach the origin from s.Via.
func CheckVia(b *Bridge, s Session) error {
	if !s.Via.IsValid() {
		return fmt.Errorf("the row names no Via address")
	}
	r, err := Run(b, s, Job{Kind: "who", Deadline: 30 * time.Second})
	if err != nil {
		return fmt.Errorf("who: %w", err)
	}
	if r.Who != s.Via.String() {
		return fmt.Errorf("requests arrive from %s, not %s: the row's traffic went another way", r.Who, s.Via)
	}
	return nil
}
