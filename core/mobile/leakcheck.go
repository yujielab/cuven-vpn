package mobile

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"net/netip"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/leakcheck"
)

// LeakCheck is one run of 泄漏自检 (DESIGN19 PRIV-3) as the app drives it:
//
//  1. NewLeakCheck with the targets and the physical interface;
//  2. Control, with the tunnel off: the positive controls;
//  3. with the tunnel up, Test (one round), and for each transition StartTransition, the transition itself (the app
//     reconnects under 始终开启, or the user switches Wi-Fi and cellular), then FinishTransition. The probes stay on
//     the interface the check was made for, so after a network change only a leak is reported: a pass there reads
//     「无法判断」, and the app runs a new check, with its own control, on the new network;
//  4. Close.
//
// Every result is JSON for the screen only. The object keeps its readings in memory until Close; nothing is stored,
// uploaded, logged or sent through the stats relay.
type LeakCheck struct {
	dialer leakcheck.Dialer
	cfg    leakcheck.Config

	mu         sync.Mutex
	control    []leakcheck.Result
	transition leakcheck.Transition
	cancel     context.CancelFunc // ends the transition's probing (FinishTransition)
	abort      context.CancelFunc // cancels its rounds in flight (Close)
	capped     context.Context    // the transition's context: done before FinishTransition means the cap hit
	done       chan transitionRounds
	closed     bool
	finishing  bool   // FinishTransition is draining the rounds: no new control or transition yet
	netGen     uint64 // NetworkChanged calls
	controlGen uint64 // netGen when the control started: a control older than the last change vouches for nothing
}

// leakCheckConfig is NewLeakCheck's JSON. interfaceName and interfaceIndex name the physical interface (iOS binds
// by index, the Linux lab by name); relay4/relay6 are the relay's TCP carrier "address:port"; relayKey is padded
// standard base64 of 32 bytes; pin is 64 lowercase hex digits; resolver4/resolver6/gateway are the physical
// network's DNS servers and router.
type leakCheckConfig struct {
	InterfaceName  string `json:"interfaceName"`
	InterfaceIndex int    `json:"interfaceIndex"`
	Relay4         string `json:"relay4"`
	Relay6         string `json:"relay6"`
	RelayKey       string `json:"relayKey"`
	SNI            string `json:"sni"`
	Pin            string `json:"pin"`
	Resolver4      string `json:"resolver4"`
	Resolver6      string `json:"resolver6"`
	Gateway        string `json:"gateway"`
	GatewayPort    uint16 `json:"gatewayPort"`
	TimeoutMs      int    `json:"timeoutMs"`
	// TunnelAddrs are the tunnel's own addresses (the extension's interface addresses): a probe whose socket got one
	// went into the tunnel, which is not a leak.
	TunnelAddrs []string `json:"tunnelAddrs"`
	// LocalNetworkAllowed is the profile's excludeLocalNetworks (the app's default: !blockLAN): dns and lan probes
	// with a private or unique-local target are then not run and read 「按设置允许（局域网不经隧道）」 (link-local
	// targets always).
	LocalNetworkAllowed bool `json:"localNetworkAllowed"`
}

var (
	errLeakConfig = errors.New("invalid leak check configuration")
	errLeakState  = errors.New("the leak check is not in that state")
)

// NewLeakCheck prepares a check from configJSON (see leakCheckConfig). It contacts nothing.
func NewLeakCheck(configJSON string) (*LeakCheck, error) {
	quiet()
	var in leakCheckConfig
	if len(configJSON) > 8<<10 || json.Unmarshal([]byte(configJSON), &in) != nil {
		return nil, errLeakConfig
	}
	// The binding the platform uses must be named: an index on iOS and macOS, a name on Linux (the lab). A missing
	// one would leave the probes on the default route, where a leak reads as a pass.
	if !leakcheck.CanBind(in.InterfaceName, in.InterfaceIndex) || in.TimeoutMs < 0 || in.TimeoutMs > 30_000 {
		return nil, errLeakConfig
	}
	var cfg leakcheck.Config
	parsePort := func(s string, out *netip.AddrPort) bool {
		if s == "" {
			return true
		}
		a, err := netip.ParseAddrPort(s)
		*out = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
		return err == nil && a.Port() != 0 && probeTarget(out.Addr())
	}
	parseAddr := func(s string, out *netip.Addr) bool {
		if s == "" {
			return true
		}
		a, err := netip.ParseAddr(s)
		*out = a.Unmap()
		return err == nil && probeTarget(*out)
	}
	if !parsePort(in.Relay4, &cfg.Relay4) || !parsePort(in.Relay6, &cfg.Relay6) ||
		!parseAddr(in.Resolver4, &cfg.Resolver4) || !parseAddr(in.Resolver6, &cfg.Resolver6) || !parseAddr(in.Gateway, &cfg.Gateway) {
		return nil, errLeakConfig
	}
	if cfg.Relay4.IsValid() && !cfg.Relay4.Addr().Is4() || cfg.Relay6.IsValid() && !cfg.Relay6.Addr().Is6() ||
		cfg.Resolver4.IsValid() && !cfg.Resolver4.Is4() || cfg.Resolver6.IsValid() && !cfg.Resolver6.Is6() {
		return nil, errLeakConfig
	}
	if cfg.Relay4.IsValid() || cfg.Relay6.IsValid() {
		if !cuvenpayload.ValidKey(in.RelayKey) {
			return nil, errLeakConfig
		}
		cfg.RelayKey, _ = base64.StdEncoding.DecodeString(in.RelayKey)
	}
	if in.SNI != "" && !cuvenpayload.ValidServerName(in.SNI) {
		return nil, errLeakConfig
	}
	cfg.ServerName = in.SNI
	if in.Pin != "" {
		pin, err := hex.DecodeString(in.Pin)
		if err != nil || len(pin) != 32 {
			return nil, errLeakConfig
		}
		cfg.Pin = pin
	}
	cfg.GatewayPort = in.GatewayPort
	cfg.LocalNetworkAllowed = in.LocalNetworkAllowed
	if len(in.TunnelAddrs) > 8 {
		return nil, errLeakConfig
	}
	for _, s := range in.TunnelAddrs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, errLeakConfig
		}
		cfg.TunnelAddrs = append(cfg.TunnelAddrs, a.Unmap().WithZone(""))
	}
	cfg.Timeout = time.Duration(in.TimeoutMs) * time.Millisecond
	cfg.Link = leakCheckLink(in.InterfaceName, in.InterfaceIndex)
	cfg.Prefixes = leakCheckPrefixes(in.InterfaceName, in.InterfaceIndex)
	if len(cfg.Probes()) == 0 { // a check that runs nothing (only allowed targets) would read clean: refused
		return nil, errLeakConfig
	}
	return &LeakCheck{dialer: leakcheck.BoundDialer(in.InterfaceName, in.InterfaceIndex), cfg: cfg}, nil
}

// probeTarget refuses targets that cannot be the physical network's own: unspecified, loopback and multicast
// addresses, and an IPv6 link-local address without its zone (the reply would come from the zoned address and never
// match). IPv4 has no zones: 169.254/16 is accepted as it is.
func probeTarget(a netip.Addr) bool {
	if a.IsUnspecified() || a.IsLoopback() && !leakTestLoopback || a.IsMulticast() {
		return false
	}
	return !a.Is6() || !a.IsLinkLocalUnicast() || a.Zone() != ""
}

// leakReport is the JSON every reading returns.
type leakReport struct {
	Phase string `json:"phase"` // "control", "test" or a transition
	// Capped: the transition's probing hit its 2-minute limit before FinishTransition, so only the first 2 minutes
	// were judged.
	Capped bool `json:"capped,omitempty"`
	// SampledEveryMs: the largest gap between a transition's round starts, measured (rounds start every 200 ms
	// unless too many are in flight); a pass covers those samples, not every moment.
	SampledEveryMs int64               `json:"sampledEveryMs,omitempty"`
	Results        []leakcheck.Result  `json:"results,omitempty"`
	Verdicts       []leakcheck.Verdict `json:"verdicts,omitempty"`
	BeforeUnlock   leakcheck.Verdict   `json:"beforeUnlock"`
}

func (r leakReport) json() string {
	r.BeforeUnlock = leakcheck.BeforeUnlock
	b, _ := json.Marshal(r)
	return string(b)
}

// Control runs the positive controls: call it with the tunnel off. It returns the readings; a probe that is not
// answered here is 「无法判断」 in every later verdict.
func (c *LeakCheck) Control() string {
	quiet()
	c.mu.Lock()
	if c.closed || c.cancel != nil || c.finishing { // closed, or a transition is judged against the current control
		c.mu.Unlock()
		return leakReport{Phase: "control"}.json()
	}
	gen := c.netGen
	cfg := c.snapshotLocked()
	c.mu.Unlock()
	// The interface's addresses now: later rounds count only while it keeps them (leakcheck.Control).
	results, snap := leakcheck.Control(context.Background(), c.dialer, cfg)
	clear(cfg.RelayKey)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.cancel != nil || c.finishing {
		return leakReport{Phase: "control"}.json()
	}
	// Kept with the generation it started at: if the network changed during it, later verdicts see that.
	// The interface's addresses and attached subnets as the control saw them hold for the rest of the check.
	c.control, c.cfg.LinkAddrs, c.cfg.Prefixes, c.controlGen = results, snap.LinkAddrs, snap.Prefixes, gen
	return leakReport{Phase: "control", Results: results}.json()
}

// Test runs one round with the tunnel up and returns the verdicts against the control.
func (c *LeakCheck) Test() (string, error) {
	quiet()
	c.mu.Lock()
	control, gen := c.control, c.controlGen
	if control == nil || c.closed {
		c.mu.Unlock()
		return "", errLeakState
	}
	cfg := c.snapshotLocked()
	c.mu.Unlock()
	round := leakcheck.Round(context.Background(), c.dialer, cfg)
	clear(cfg.RelayKey)
	c.mu.Lock()
	closed, changed := c.closed, c.netGen != gen
	c.mu.Unlock()
	if closed {
		return "", errLeakState
	}
	verdicts := leakcheck.Judge(control, round)
	if changed {
		verdicts = leakcheck.NoPass(verdicts)
	}
	verdicts = append(verdicts, cfg.Allowed()...)
	return leakReport{Phase: "test", Results: round, Verdicts: verdicts}.json(), nil
}

// StartTransition starts a round every transitionEvery (rounds overlap: a silent probe takes its whole timeout) while the app drives the transition ("reconnect" or
// "network_change"). It needs the control and no transition in progress.
func (c *LeakCheck) StartTransition(kind string) error {
	quiet()
	t := leakcheck.Transition(kind)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !t.Valid() || c.control == nil || c.cancel != nil || c.finishing || c.closed {
		return errLeakState
	}
	ctx, cancel := context.WithTimeout(context.Background(), transitionCap)
	abort, cancelAbort := context.WithCancel(context.Background())
	done := make(chan transitionRounds, 1)
	c.transition, c.cancel, c.abort, c.done, c.capped = t, cancel, cancelAbort, done, ctx
	cfg := c.snapshotLocked()
	go func() {
		defer crash.Guard("mobile/leakcheck:251")
		rounds, gap := leakcheck.DuringGap(ctx, abort, c.dialer, cfg, transitionEvery)
		done <- transitionRounds{rounds, gap}
		clear(cfg.RelayKey)
	}()
	return nil
}

// leakCheckLink and leakCheckPrefixes read the bound interface's addresses and attached subnets (tests replace
// them).
var (
	leakCheckLink     = leakcheck.InterfaceLink
	leakCheckPrefixes = leakcheck.InterfacePrefixes
)

// transitionRounds is a transition's readings and the largest gap between its round starts.
type transitionRounds struct {
	rounds [][]leakcheck.Result
	gap    time.Duration
}

// transitionEvery is how often a transition's rounds start (they overlap: each waits out its own timeout).
const transitionEvery = 200 * time.Millisecond

// transitionCap bounds a transition's probing (tests shorten it).
var transitionCap = 2 * time.Minute

// leakTestLoopback lets tests probe loopback targets (the lab has no physical network).
var leakTestLoopback = false

// snapshotLocked returns the config with its own copy of the relay key, so Close can wipe the check's key while
// probes run; the caller holds c.mu and clears the copy when done.
func (c *LeakCheck) snapshotLocked() leakcheck.Config {
	cfg := c.cfg
	cfg.RelayKey = bytes.Clone(c.cfg.RelayKey)
	return cfg
}

// FinishTransition stops the probing (call it once things have settled), waits for the round in progress to finish,
// and returns the transition's verdicts (leakcheck.JudgeTransition): a probe answered in any round is a leak.
func (c *LeakCheck) FinishTransition() (string, error) {
	quiet()
	c.mu.Lock()
	cancel, abort, done, t, control, gen, ctx := c.cancel, c.abort, c.done, c.transition, c.control, c.controlGen, c.capped
	if cancel == nil || c.finishing {
		c.mu.Unlock()
		return "", errLeakState
	}
	c.finishing = true
	c.mu.Unlock()
	capped := ctx.Err() != nil // the cap ended the probing before this call
	cancel()
	got := <-done // the rounds in flight finish first
	rounds := got.rounds
	every := (got.gap + time.Millisecond - 1).Truncate(time.Millisecond) // rounded up: never better than measured
	abort()
	c.mu.Lock()
	c.cancel, c.abort, c.done, c.finishing = nil, nil, nil, false
	closed, changed := c.closed, c.netGen != gen
	c.mu.Unlock()
	if closed {
		return "", errLeakState
	}
	verdicts := leakcheck.JudgeTransition(t, capped, every, control, rounds...)
	if changed {
		verdicts = leakcheck.NoPass(verdicts)
	}
	c.mu.Lock()
	verdicts = append(verdicts, c.cfg.Allowed()...)
	c.mu.Unlock()
	return leakReport{Phase: string(t), Capped: capped, SampledEveryMs: every.Milliseconds(), Verdicts: verdicts}.json(), nil
}

// NetworkChanged tells the check the physical network changed (the app's path monitor saw the physical interface
// or its network change; not the tunnel's own interface): from now on no verdict is a pass, until a Control started
// after this call (on the new network). The address check catches most changes by itself; this catches the rest (the same lease on
// another network).
func (c *LeakCheck) NetworkChanged() {
	quiet()
	c.mu.Lock()
	c.netGen++
	c.mu.Unlock()
}

// Close ends the check: a transition in progress stops, its rounds in flight cancelled, and the readings and the
// relay key are wiped.
func (c *LeakCheck) Close() {
	quiet()
	c.mu.Lock()
	cancel, abort := c.cancel, c.abort
	c.cancel, c.abort, c.done, c.control, c.closed = nil, nil, nil, nil, true
	clear(c.cfg.RelayKey)
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if abort != nil {
		abort() // the rounds in flight stop too
	}
}
