//go:build fieldlab && advlab && linux

package speed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	// ViaAlso are further addresses the origin may see the row's requests from: a Solomon row with TCP 加速, whose
	// TCP connections the relay terminates and dials itself from the server namespace.
	ViaAlso []netip.Addr
	// RestartClient stops the client, calls beforeStart (when non-nil) once the old client is gone, and starts a
	// fresh one (no session state carried over), returning the time from launch to ready; nil for a row with no
	// client (Direct). The harness arms the bridge's first-packet timestamp in beforeStart, so the old client's
	// last packets are not taken for the new one's first.
	RestartClient func(beforeStart func()) (time.Duration, error)
}

// Direct is the path without any protocol: the driver connects to the origin across the bridge.
type Direct struct{}

func (Direct) Name() string                     { return "direct" }
func (Direct) Config() string                   { return "no tunnel: kernel TCP across the emulated path" }
func (Direct) Version() string                  { return "kernel" }
func (Direct) Crossing(sender, _ string) string { return "kernel TCP " + sender }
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
	cmd.Env = append(append(CleanEnv(), h3Env()...), roleEnv+"=origin", "FIELDLAB_SPEED_SENDER="+sender)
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
	args := NamespaceArgs(b.ClientNS, self())
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(append(CleanEnv(), h3Env()...), roleEnv+"=driver", "FIELDLAB_SPEED_JOB="+string(spec))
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

// checkTools fails early when the container lacks what the bridge needs.
func checkTools() error {
	for _, tool := range []string{"ip", "taskset"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("%s not installed (apt-get install iproute2 util-linux)", tool)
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

// ConnectError is a row failing to connect across the emulated path: a client still not ready by its deadline, or
// a request through a running tunnel that timed out. It is the protocol's failure (kept at the penalty value and
// flagged), never the harness's.
type ConnectError struct{ error }

func (e ConnectError) Unwrap() error { return e.error }

// ConnectFailure wraps err as a ConnectError, for rows of other packages whose client reports that its session did
// not come up across the path.
func ConnectFailure(err error) error { return ConnectError{err} }

// CheckVia confirms that s's requests reach the origin from s.Via. A request that fails or times out over the
// tunnel is a ConnectError; one that arrives from the wrong address (a client that went another way, such as
// through NO_PROXY) is a plain error: the harness's, and the run is redone.
func CheckVia(b *Bridge, s Session) error {
	if !s.Via.IsValid() {
		return fmt.Errorf("the row names no Via address")
	}
	r, err := Run(b, s, Job{Kind: "who", Deadline: 30 * time.Second})
	if err != nil {
		return ConnectError{fmt.Errorf("first request through the tunnel: %w", err)}
	}
	if r.Who != s.Via.String() && !slices.ContainsFunc(s.ViaAlso, func(a netip.Addr) bool { return r.Who == a.String() }) {
		return fmt.Errorf("requests arrive from %s, not %s: the row's traffic went another way", r.Who, s.Via)
	}
	return nil
}
