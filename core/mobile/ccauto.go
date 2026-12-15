package mobile

import (
	"context"
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// 自动 (DESIGN17 E5): the tunnel's congestion controller chosen per connection from measured path conditions. It is a
// fixed rule, not a model and not a U8 action. It reads the throttle controller's closed QUIC windows (agile's
// read-only accessor) and keeps per network, in memory only, keyed by the salted gateway digest:
//
//   - Policed: under a policer signal from the throttle controller it picks NewReno at once. The signal is an A/B
//     trial running on this network, a TCP-better verdict in force on it, or (once promoted) the U3 classifier's
//     policed class; a bare loss suspicion is not one, since it covers every lossy, long window. 断路器 and BBRv3 are
//     never used against a policer, and the throttle classifier's inputs stay honest. A lossy, long path whose A/B
//     found TCP no better gets L.
//   - Lossy and long: two of the last three windows have loss ≥ 2 % with ≥ 10 lost packets in either direction and
//     SRTT ≥ 80 ms. It picks ccLossyLong (L, from wire's E6 lab table).
//   - Clean: after six consecutive clean windows (neither lossy nor policed) it picks NewReno.
//
// Every other change is limited to one per 10 minutes per network; returning to NewReno under a policer is not, so
// the limit can never keep 断路器 against one. The upload controller changes through patch 19 at a window boundary;
// the download controller is only asked for in the NEG bits when the arbiter connects a carrier for its own reasons:
// 自动 never starts a reconnect, a migration or a carrier change. Without the accessor no window arrives and it stays
// NewReno.

// Tunnel congestion-control modes: SetTunnelCC's values and 自动's choices.
const (
	tunnelCCNewReno int64 = 0 // the default
	tunnelCCBreaker int64 = 1 // 断路器: NewReno with patch 15's datagram bypass and breaker
	tunnelCCBBR3    int64 = 2 // BBRv3 (core/internal/cc/bbr3)
	tunnelCCAuto    int64 = 3 // 自动: this file's rule (the default, Solomon push)
)

var errInvalidTunnelCC = errors.New("tunnel congestion control must be 0, 1, 2 or 3")

// SetTunnelCC chooses 隧道拥塞控制 (实验性功能 slot 15, DESIGN17 E7) for the next start: 0 NewReno, 1 断路器, 2 BBRv3,
// 3 自动 (a new engine's default, defaultTunnelCC; the extension calls this only for a choice the user made). It applies to the HTTPS/3 carrier only: upload through the connection's own controller,
// download by asking the relay in the NEG bits, which it may not grant. 高安全模式 (StartWireGuard's highSecurity) always
// runs NewReno and asks for nothing. It returns an error for other values and once the engine has started.
func (e *Engine) SetTunnelCC(mode int64) error {
	quiet()
	if mode < tunnelCCNewReno || mode > tunnelCCAuto {
		return errInvalidTunnelCC
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state != engineIdle {
		return errEngineUsed
	}
	e.tunnelCC = mode
	return nil
}

// tunnelCCMode returns the choice for the next start.
func (e *Engine) tunnelCCMode() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tunnelCC
}

// tunnelCCConfig is what StartWireGuard puts in wg.Config: the chosen controller and, for 自动, the chooser the
// tunnel asks at each HTTPS/3 carrier connection. 高安全模式 never changes controller (DESIGN17 E4): NewReno and no
// chooser, whatever was chosen, because wg sends what the config says.
func (e *Engine) tunnelCCConfig(highSecurity bool) (wg.TunnelCC, func() wg.TunnelCC) {
	mode := e.tunnelCCMode()
	e.autoOn.Store(!highSecurity && mode == tunnelCCAuto)
	e.smartHigh.Store(highSecurity)
	if highSecurity || mode < tunnelCCNewReno || mode > tunnelCCAuto {
		return wg.TunnelCCNewReno, nil
	}
	if mode != tunnelCCAuto {
		return wg.TunnelCC(mode), nil
	}
	return wg.TunnelCCAuto, func() wg.TunnelCC { return wg.TunnelCC(e.auto.choice(ccNetworkKey())) }
}

// ccNetworkKey is 自动's per-network key: the salted gateway digest of the path the carriers bind to (the latest
// NetworkChanged's, not a SetNetworkIdentity that no path report has taken up yet). The window feed (feedAuto) uses
// the same key.
// Networks without an identity share "".
func ccNetworkKey() string {
	return currentHint().Network
}

// ccNames are the Stats names of the controllers.
// Index wg.TunnelCCBBR1 is reported only: TCP-TERM's loss-tolerant upload controller where BBRv3 does not install.
var ccNames = [...]string{tunnelCCNewReno: "newreno", tunnelCCBreaker: "breaker", tunnelCCBBR3: "bbr3",
	wg.TunnelCCBBR1: "bbr1", wg.TunnelCCLossTol: "losstol"}

// ccName returns a controller's Stats name, "" for anything else.
func ccName(mode int64) string {
	if mode < 0 || mode >= int64(len(ccNames)) {
		return ""
	}
	return ccNames[mode]
}

// ccReporter is implemented by *wg.Tunnel: the current HTTPS/3 carrier's upload controller (ok false on another
// carrier or none) and the features its relay granted, among them the download controller (tcc 断路器, bb3 BBRv3).
type ccReporter interface {
	UplinkCC() (wg.UplinkCCStatus, bool)
	RelayGranted() cuventransport.NegSet
	CarrierLimits() wg.CarrierLimits
}

// tunnelCCBBR1 is BBRv1 (quic-go's BBR, as TUIC and Hysteria ship it): 自动's loss-tolerant upload controller. Not a
// SetTunnelCC value; the download stays the relay's.
const tunnelCCBBR1 = int64(wg.TunnelCCBBR1)

// ccLossyLong is L, the controller 自动 picks on a lossy, long path: a three-way switch (lead decision), set by name
// with SetLossyUploader: "losstol" (the default: r17-losscc's loss-tolerant controller, BBRv1 with the random-loss
// compensation; shield's interleaved A/B, n=3: identical to BBRv1 at 0 % loss, equal within the run-to-run spread at
// 1–3 %, the 1 %/200 ms mean slightly lower, ahead at 10 %), "bbr1" (BBRv1, what TUIC and Hysteria ship) or "bbr3".
//
// ccLossyLong, ccClean and ccUnseenLossTolerant are read by 自动's feed goroutine while SetLossyUploader (and the
// tests) set them: atomics, read through their accessors.
var ccLossyLongV = newAtomicInt64(int64(wg.TunnelCCLossTol))

// ccLossyLong is the current lossy-long pick.
func ccLossyLong() int64 { return ccLossyLongV.Load() }

func newAtomicInt64(v int64) *atomic.Int64 {
	var a atomic.Int64
	a.Store(v)
	return &a
}

// ccLossTol is r17-losscc's loss-tolerant controller as a wg.TunnelCC value; -1 until it registers one (then
// SetLossyUploader("losstol") selects it).
var ccLossTol int64 = -1

// SetLossyUploader picks 自动's lossy, long-path uploader by name (bbr1, losstol, bbr3) for the next start; it reports
// whether the name is known (losstol only once registered).
func SetLossyUploader(name string) bool {
	quiet()
	switch name {
	case "bbr1":
		ccLossyLongV.Store(tunnelCCBBR1)
	case "bbr3":
		ccLossyLongV.Store(tunnelCCBBR3)
	case "losstol":
		if ccLossTol < 0 {
			return false
		}
		ccLossyLongV.Store(ccLossTol)
	default:
		return false
	}
	return true
}

// ccClean is the controller 自动 picks on a clean path and starts a new network with. The Solomon push sets it to
// BBRv3 (push_defaults.go): bufferbloat is not loss, so a clean window can still sit behind a deep FIFO, where
// BBRv3 measured 4.5× NewReno's working latency for 1.6–4.4 % goodput. Under a policer 自动 still picks NewReno.
var ccCleanV = newAtomicInt64(tunnelCCNewReno)

// ccClean is the current clean pick.
func ccClean() int64 { return ccCleanV.Load() }

// The rule's thresholds (DESIGN17 E5).
const (
	ccLossRatio      = 0.02
	ccMinLost        = 10
	ccLongRTT        = 80 * time.Millisecond
	ccLossyOf        = 3 // windows considered
	ccLossyNeeded    = 2 // of them lossy and long
	ccCleanWindows   = 6
	ccSwitchInterval = 10 * time.Minute
	// ccMaxNetworks bounds the per-network state; the oldest network is forgotten first.
	ccMaxNetworks = 32
)

// ccWindow is one closed QUIC window as the throttle controller reports it (wg.ThrottleView): loss ratios and counts
// per direction and the SRTT, and whether a policer signal (an A/B running or a TCP-better verdict in force on the
// network) holds after the window.
type ccWindow struct {
	wg.WindowView
	Policed bool
	// FECLoss is the FEC session's upload path loss (relay-measured, before repair) when the window was read; 0
	// without fec (r17).
	FECLoss float64
}

// ccFECRandom is r17's classification switch: a window whose FEC-measured path loss is at least ccRandomLoss counts
// as lossy for 自动's lossy uploader (SetLossyUploader), whatever its RTT, beside the lossy-long rule. Off: the
// lossy-long rule alone.
var ccFECRandom = true

// ccRandomLoss is the FEC-measured upload path loss (before repair) that marks a window as randomly lossy.
const ccRandomLoss = 0.01

// random reports FEC-measured random loss (ccFECRandom on).
func (w ccWindow) random() bool { return ccFECRandom && w.FECLoss >= ccRandomLoss }

// lossyLong reports whether the window has loss ≥ 2 % with ≥ 10 lost packets in either direction and SRTT ≥ 80 ms.
func (w ccWindow) lossyLong() bool {
	return w.SRTT >= ccLongRTT && w.lossy()
}

// lossTolerant reports whether the window wants a loss-tolerant controller (Solomon push): lossy, or long (base delay
// ≥ 80 ms, where NewReno's recovery is slow even without loss). Such a window is not clean either, so a long, clean
// path does not swing back to NewReno every switch interval.
func (w ccWindow) lossTolerant() bool {
	return w.lossy() || w.long()
}

// long reports a long path: the base delay (MinRTT) at least 80 ms. A queue inflates SRTT but not MinRTT, so a
// bloated short path stays clean and keeps the clean pick (BBRv3, for bufferbloat); without a MinRTT, SRTT decides.
func (w ccWindow) long() bool {
	if w.MinRTT > 0 {
		return w.MinRTT >= ccLongRTT
	}
	return w.SRTT >= ccLongRTT
}

// lossy reports loss ≥ 2 % with ≥ 10 lost packets in either direction.
func (w ccWindow) lossy() bool {
	return (w.UpLost >= ccMinLost && w.UpLoss >= ccLossRatio) || (w.DownLost >= ccMinLost && w.DownLoss >= ccLossRatio)
}

// ccNetwork is 自动's state for one network.
type ccNetwork struct {
	// recent holds whether each of the latest windows was lossy and long, newest first; count are valid.
	recent [ccLossyOf]bool
	count  int
	clean  int
	choice int64
	// switched is when choice last changed; zero before the first change.
	switched time.Time
	seen     time.Time
	// bbr3Until is when BBRv3 may be chosen here again after it fell back to NewReno on this network.
	bbr3Until time.Time
	// provisional: choice is still the unseen network's start pick (ccUnseenLossTolerant); leaving it is a
	// classification, not a switch, so it does not start ccSwitchInterval.
	provisional bool
}

// ccAuto is 自动 for one engine. Safe for concurrent use.
type ccAuto struct {
	mu       sync.Mutex
	networks map[string]*ccNetwork
	switches int64
}

// observe feeds one closed window on network (the salted gateway digest, "" when unknown) and returns the
// controller 自动 wants now and whether that is a change.
func (a *ccAuto) observe(network string, w ccWindow, now time.Time) (choice int64, changed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.network(network, now)
	copy(n.recent[1:], n.recent[:ccLossyOf-1])
	n.recent[0] = w.lossTolerant() || w.random()
	n.count = min(n.count+1, ccLossyOf)
	if w.Policed || w.lossTolerant() || w.random() {
		n.clean = 0
	} else {
		n.clean++
	}
	want := n.choice
	switch {
	case w.Policed:
		want = tunnelCCNewReno
	case n.lossyLong():
		want = ccLossyLong()
		if want == tunnelCCBBR3 && now.Before(n.bbr3Until) {
			want = tunnelCCBreaker // BBRv3 broke an invariant on this network not long ago
		}
	case n.clean >= ccCleanWindows:
		want = ccClean()
		if want == tunnelCCBBR3 && now.Before(n.bbr3Until) {
			want = tunnelCCNewReno // BBRv3 broke an invariant on this network not long ago
		}
	}
	if want == n.choice {
		return n.choice, false
	}
	toPolicer := w.Policed && want == tunnelCCNewReno
	if !toPolicer && !n.switched.IsZero() && now.Sub(n.switched) < ccSwitchInterval {
		return n.choice, false
	}
	n.choice = want
	if n.provisional {
		n.provisional = false // classified: like a new network before, its first real switch is not held back
	} else {
		n.switched = now
	}
	a.switches++
	return want, true
}

// police records a policer signal on network without a window (an A/B runs on TCP, a verdict keeps QUIC away): back
// to NewReno at once, as a policed window does.
func (a *ccAuto) police(network string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.network(network, now)
	n.clean = 0
	if n.choice != tunnelCCNewReno {
		n.choice, n.switched, n.provisional = tunnelCCNewReno, now, false
		a.switches++
	}
}

// noteBBR3Fallback: a BBRv3 the carrier installed and then replaced with NewReno (an invariant broke) is not asked
// for again on this network for a while (bbr3FellBack).
func (e *Engine) noteBBR3Fallback(tunnel any, network string, now time.Time) {
	c, ok := tunnel.(uplinkController)
	if !ok {
		return
	}
	st, ok := c.UplinkCC()
	if !ok || st.Requested != wg.TunnelCCBBR3 || st.BBR3Unavailable {
		return
	}
	// Replaced after it ran (no error, NewReno in effect), or refused at install because it failed to start. The
	// fork's passing refusals (too soon, handshake not confirmed) are not a verdict on BBRv3.
	if (st.Err == nil && st.InEffect != wg.TunnelCCBBR3) || errors.Is(st.Err, quic.ErrCongestionControlStart) {
		e.auto.bbr3FellBack(network, now)
	}
}

// ccBBR3Avoid is how long a network avoids BBRv3 after BBRv3 fell back to NewReno there (an invariant broke).
const ccBBR3Avoid = time.Hour

// bbr3FellBack records that BBRv3 was replaced by NewReno on network: for ccBBR3Avoid 自动 chooses 断路器 where it
// would choose BBRv3, and a current BBRv3 choice moves to 断路器 at once (so the next connection does not ask for bb3).
func (a *ccAuto) bbr3FellBack(network string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.network(network, now)
	n.bbr3Until = now.Add(ccBBR3Avoid)
	if n.choice == tunnelCCBBR3 {
		n.choice, n.switched, n.provisional = tunnelCCBreaker, now, false
		a.switches++
	}
}

// choice returns 自动's current choice on network: NewReno for a network it has not seen.
func (a *ccAuto) choice(network string) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, ok := a.networks[network]; ok {
		return n.choice
	}
	return ccStart() // a network 自动 has no window of yet starts on the start pick, as network() creates it
}

// ccUnseenLossTolerant is shield's switch (UDP cells): a network 自动 has no window of yet starts on the lossy
// uploader (ccLossyLong) and moves to the clean pick once ccCleanWindows clean windows say so (about a minute),
// instead of starting on the clean pick and needing two lossy 10 s windows (20 s or more) to leave it. BBRv3, the clean
// pick, collapses under 10 % random loss: a real-time UDP flow lost 40-80 % for the whole first 20 s of a session.
// On by default: shield's UDP cells, n=3, 80 ms, with fec: 2 Mbit/s real-time round-trip loss 0.00 against 76 % at
// 10 % loss (HTTP/3 download 10.7 against 7.0 Mbit/s), unchanged at 0 %, behind a 1 s FIFO and at 3 % (loss, jitter
// and download within the run spread).
var ccUnseenLossTolerantV = func() *atomic.Bool { var b atomic.Bool; b.Store(true); return &b }()

// ccUnseenLossTolerant is the switch's current value.
func ccUnseenLossTolerant() bool { return ccUnseenLossTolerantV.Load() }

// ccStart is the controller a network 自动 has not seen starts on.
func ccStart() int64 {
	if ccUnseenLossTolerant() {
		return ccLossyLong()
	}
	return ccClean()
}

// switchCount returns how many times 自动 changed its choice.
func (a *ccAuto) switchCount() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.switches
}

// lossyLong reports two lossy windows among the latest three: lossy and long, or with FEC-measured random loss.
func (n *ccNetwork) lossyLong() bool {
	k := 0
	for _, v := range n.recent[:n.count] {
		if v {
			k++
		}
	}
	return k >= ccLossyNeeded
}

// network returns the state of a network, creating it; mu is held.
func (a *ccAuto) network(key string, now time.Time) *ccNetwork {
	if a.networks == nil {
		a.networks = make(map[string]*ccNetwork)
	}
	n, ok := a.networks[key]
	if !ok {
		if len(a.networks) >= ccMaxNetworks {
			var oldest string
			var at time.Time
			for k, v := range a.networks {
				if at.IsZero() || v.seen.Before(at) {
					oldest, at = k, v.seen
				}
			}
			delete(a.networks, oldest)
		}
		n = &ccNetwork{choice: ccStart(), provisional: ccUnseenLossTolerant()}
		a.networks[key] = n
	}
	n.seen = now
	return n
}

// ccPollInterval is how often 自动 reads the throttle controller's view; windows close every 10 s, so each is read
// well within its own window. Tests shorten it.
var ccPollInterval = time.Second

// autoFeeds counts running feedAuto goroutines, for the tests.
var autoFeeds atomic.Int64

// fecViewer is implemented by *wg.Tunnel: LOSSY-1's counters and the relay-measured upload path loss.
type fecViewer interface{ FEC() wg.FECStats }

// throttleViewer is implemented by *wg.Tunnel: the throttle controller's latest windows (agile, DESIGN17 E5).
type throttleViewer interface{ ThrottleView() wg.ThrottleView }

// innerWaiter is implemented by *wg.Tunnel (agile, COST-5a): WaitInner blocks while the tunnel is idle (asleep, or
// no inner packet for a while) and returns at the next inner packet, or zero when ctx ends.
type innerWaiter interface {
	WaitInner(ctx context.Context) time.Time
}

// uplinkController is implemented by *wg.Tunnel (hs, patch 19): the current HTTPS/3 carrier's upload controller
// and its mid-connection switch. 自动 rate-limits itself (one change per 10 minutes per network, except back to
// NewReno under a policer); the fork also refuses a change within 10 s of the last.
type uplinkController interface {
	UplinkCC() (wg.UplinkCCStatus, bool)
	SetUplinkCC(wg.TunnelCC) error
}

// syncUplink asks the current carrier for want unless it already asked for it. A request the carrier refused for a
// passing reason (the fork's 10 s limit, a handshake not yet confirmed) is asked again at the next poll; one it
// cannot grant on this connection (断路器 without the relay's tcc) waits for the next carrier connection, which asks
// the relay through the chooser.
func syncUplink(tunnel any, want int64) {
	c, ok := tunnel.(uplinkController)
	if !ok {
		return
	}
	st, ok := c.UplinkCC()
	if !ok {
		return // not on HTTPS/3 now: the chooser decides at the next QUIC connection
	}
	// Only the fork's passing refusals are asked again; a controller that failed to start, 断路器 without the relay's
	// grant or a closed connection are not (the next connection asks afresh).
	retry := errors.Is(st.Err, quic.ErrCongestionControlTooSoon) || errors.Is(st.Err, quic.ErrHandshakeNotConfirmed)
	if int64(st.Requested) != want || retry {
		_ = c.SetUplinkCC(wg.TunnelCC(want))
	}
}

// feedAuto feeds 自动 each window the throttle controller closes, oldest first, until the session ends:
//   - windows come from ThrottleView.Recent, which no remedy clears, so the lossy window that led to one is fed too;
//   - a policer signal (an A/B running on the network, which always runs on TCP, or a TCP-better verdict in force)
//     is read at every poll, windows or not, and brings 自动 back to NewReno at once (ccAuto.police);
//   - the upload controller follows 自动's choice for the current network whenever the carrier's requested one differs
//     (syncUplink), so a network change or a reconnect moves it too.
//
// The download controller follows at the next carrier connection the arbiter makes for its own reasons (the
// chooser), never by a reconnect of 自动's. An idle tunnel closes no windows and moves no controller, so the feed
// does not poll it (WaitInner): no timer wakes the phone while nothing is sent, and the first inner packet resumes
// the polls.
func (e *Engine) feedAuto(live *session, viewer throttleViewer) {
	autoFeeds.Add(1)
	defer autoFeeds.Add(-1)
	ticker := time.NewTicker(ccPollInterval)
	defer ticker.Stop()
	ctx, cancel := context.WithCancel(live.ctx)
	defer cancel()
	if live.closed != nil {
		go func() {
			defer crash.Guard("mobile/ccauto:371")
			select {
			case <-live.closed:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	waiter, _ := live.tunnel.(innerWaiter)
	var seen uint64 // the tunnel is new: every window it closes is this session's
	for {
		select {
		case <-live.ctx.Done():
			return
		case <-live.closed: // the tunnel ended before Stop; a nil channel never fires
			return
		case <-ticker.C:
		}
		if waiter != nil && waiter.WaitInner(ctx).IsZero() && ctx.Err() != nil {
			return
		}
		v := viewer.ThrottleView()
		key, now := ccNetworkKey(), time.Now()
		policed := v.Trial || v.TCPBetter
		var fecLoss float64
		if f, ok := live.tunnel.(fecViewer); ok {
			if st := f.FEC(); st.HasPathLoss {
				fecLoss = st.PathLoss
			}
		}
		if v.Closed > seen {
			fresh := int(min(v.Closed-seen, uint64(len(v.Recent))))
			seen = v.Closed
			for i := fresh - 1; i >= 0; i-- {
				// A window belongs to the network it was measured on (wg stamps it), even if the path changed since;
				// the policer signal is the current network's.
				windowKey := v.Recent[i].Network
				w := ccWindow{WindowView: v.Recent[i], Policed: policed && windowKey == key}
				if windowKey == key {
					w.FECLoss = fecLoss // the session's current figure: only the current network's windows
				}
				e.auto.observe(windowKey, w, now)
			}
		}
		if policed {
			e.auto.police(key, now)
		}
		syncUplink(live.tunnel, e.auto.choice(key))
		e.noteBBR3Fallback(live.tunnel, key, now)
	}
}

// The tunnel must keep these methods: a changed signature would otherwise turn 自动 and its Stats off silently.
var (
	_ throttleViewer   = (*wg.Tunnel)(nil)
	_ uplinkController = (*wg.Tunnel)(nil)
	_ ccReporter       = (*wg.Tunnel)(nil)
	_ innerWaiter      = (*wg.Tunnel)(nil)
	_ fecViewer        = (*wg.Tunnel)(nil)
)

// ccSnapshot is the tunnel's controllers as Stats shows them, read off the Stats path: wg's UplinkCC takes the
// carrier's controller lock, which a controller change holds while it waits for the QUIC connection.
type ccSnapshot struct {
	upload, download string
	// fallbacks counts controllers replaced by NewReno this session, over every carrier connection.
	fallbacks int64
	// bbr3Unavailable: BBRv3 was asked for and NewReno sends instead (not passed its gate).
	bbr3Unavailable bool
	// requested is the upload controller asked for (自动 resolved), as ccName spells it.
	requested string
}

// watchCC keeps live.cc current while the session runs (HTTPS/3 sessions whose tunnel reports its controllers).
func watchCC(live *session, reporter ccReporter) {
	ticker := time.NewTicker(ccPollInterval)
	defer ticker.Stop()
	var base, last uint64
	var age time.Duration
	for {
		// A carrier connection's count starts at 0. A new one is known by its age (CarrierLimits restarts it at
		// every install), or by a smaller count.
		if limits := reporter.CarrierLimits(); limits.OK {
			if limits.Age < age {
				base, last = base+last, 0
			}
			age = limits.Age
		}
		snap := ccSnapshot{fallbacks: clamp(base + last)}
		if st, ok := reporter.UplinkCC(); ok {
			if st.CCFallbacks < last {
				base += last
			}
			last = st.CCFallbacks
			snap.upload, snap.fallbacks = ccName(int64(st.InEffect)), clamp(base+last)
			snap.bbr3Unavailable = st.BBR3Unavailable
			snap.requested = ccName(int64(st.Requested))
			switch granted := reporter.RelayGranted(); {
			case granted.Has(cuventransport.NegBB3):
				snap.download = "bbr3"
			case granted.Has(cuventransport.NegBB1):
				snap.download = "bbr1"
			case granted.Has(cuventransport.NegTrm):
				// TCP 加速: the relay moved this session's downlink to a loss-tolerant controller (BBRv1, or BBRv3 with
				// its -bbr3-experimental), not its default (batch 15 review).
				snap.download = "trm"
			case granted.Has(cuventransport.NegTCC):
				snap.download = "breaker"
			default:
				snap.download = "none"
			}
		}
		live.cc.Store(&snap)
		select {
		case <-live.ctx.Done():
			return
		case <-live.closed:
			return
		case <-ticker.C:
		}
		// 本地空闲休眠 (battery.go): an idle tunnel changes no controller, so the watcher sleeps until the next inner
		// packet instead of waking every ccPollInterval.
		if !live.waitActive() {
			return
		}
	}
}
