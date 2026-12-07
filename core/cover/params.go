package cover

import "time"

// Timings shared by every level (SPEC4 §7.2).
const (
	// WGKeepaliveMin and WGKeepaliveMax bound the silence, without any
	// WireGuard message sent or received, after which the WireGuard keeper
	// sends a keepalive.
	WGKeepaliveMin = 10 * time.Second
	WGKeepaliveMax = 25 * time.Second
	// WGPassiveMin and WGPassiveMax bound the passive pre-emption: a
	// keepalive this long after transport data was received with nothing
	// sent since, always before wireguard-go's own fixed 10 s.
	WGPassiveMin = 2 * time.Second
	WGPassiveMax = 9500 * time.Millisecond
	// QUICKeeperMin and QUICKeeperMax bound the silence, without any
	// envelope, after which the QUIC keeper sends a small cover envelope on
	// an HTTPS/3 carrier.
	QUICKeeperMin = 4 * time.Second
	QUICKeeperMax = 14 * time.Second
	// HY2KeeperMin and HY2KeeperMax bound the silence, without any QUIC
	// packet, after which the HY2 keeper sends a cover datagram.
	HY2KeeperMin = 3 * time.Second
	HY2KeeperMax = 9 * time.Second
	// IdleKeeperMin and IdleKeeperMax bound the single keeper's silence (the WireGuard keepalive) at the end of the
	// idle ramp under the 实验性 idle-keeper switch (DESIGN19 COST-5a follow-up, wg.EnableIdleKeepers): about 160
	// keeper sends an idle hour instead of about 490. The maximum stays 4 s under the 30 s QUIC idle timeout, so a
	// lost keepalive's PTO probe still lands in time, and far under the relay's 60 s session idle timeout. NAT: one
	// lost keepalive makes a 52 s gap, past some 30 s UDP NAT timers (a device/CGNAT gate, R4).
	IdleKeeperMin = 18 * time.Second
	IdleKeeperMax = 26 * time.Second

	// ConnectEpisodeInterval is the shortest time between two connect
	// episodes of one profile.
	ConnectEpisodeInterval = 5 * time.Minute
	// StartupPeriod is how long after a carrier comes up cover sends are
	// spaced by StartupGapMin to StartupGapMax, one at a time.
	StartupPeriod = time.Second
	StartupGapMin = 1500 * time.Microsecond
	StartupGapMax = 4 * time.Millisecond
	// BurstSpacing is the pause after a micro-burst of cover envelopes.
	BurstSpacing = time.Millisecond
	// OldRelayMicroBurst is the micro-burst while the relay granted no cover
	// (an older relay with a 16-slot queue).
	OldRelayMicroBurst = 2
	// RequestLead is how soon an episode's first dummy must be due for the
	// downstream request to ride in its body; otherwise a request-only cover
	// goes out within RequestLead.
	RequestLead = 50 * time.Millisecond
	// RequestCost is what the client's budget is charged per downstream
	// cover envelope it requests (1.36 KiB: mostly large envelopes).
	RequestCost = 1393
	// DefaultSRTT stands in for an unknown carrier round-trip time.
	DefaultSRTT = 100 * time.Millisecond
)

// ClientParams are the client's cover parameters at one effective level. The
// client decides cover in both directions and holds the only budget.
type ClientParams struct {
	// Level is the effective level: Balanced on a constrained path.
	Level Level
	// IdleGap is the silence of real data after which the next real data
	// starts an episode; EpisodeSpacing is the shortest time between two
	// such episodes.
	IdleGap, EpisodeSpacing time.Duration
	// EpisodeMin to EpisodeMax upstream dummies, Rayleigh scale WindowMin
	// to WindowMax.
	EpisodeMin, EpisodeMax int
	WindowMin, WindowMax   time.Duration
	// RequestMin to RequestMax downstream envelopes per episode, Rayleigh
	// scale RequestWindowMin to RequestWindowMax.
	RequestMin, RequestMax             int
	RequestWindowMin, RequestWindowMax time.Duration
	// BluntProbability of a new flow being blunted, at most BluntPerSecond
	// flows per second.
	BluntProbability float64
	BluntPerSecond   int
	// BluntUpMin to BluntUpMax upstream dummies and BluntRequestMin to
	// BluntRequestMax requested downstream envelopes per blunted flow.
	BluntUpMin, BluntUpMax           int
	BluntRequestMin, BluntRequestMax int
	// AGF enables adaptive gap filling; MaxJitter is the delay line's
	// largest added delay (0: no delay line).
	AGF       bool
	MaxJitter time.Duration
	// Alpha is the credit earned per real envelope byte; C0 the initial and
	// Cmax the largest credit, in bytes.
	Alpha    float64
	C0, Cmax int
	// PacketsPerSecond and BytesPerSecond cap upstream cover.
	PacketsPerSecond, BytesPerSecond int
	// MicroBurst is the most cover envelopes sent back to back.
	MicroBurst int
}

// Client returns the parameters for level on the current path. A constrained
// path (Low Data Mode) uses Balanced; Strong on an expensive path requests
// downstream episodes of Balanced size. Off returns the zero value.
func Client(level Level, expensive, constrained bool) ClientParams {
	if level == Off || !level.Valid() {
		return ClientParams{}
	}
	if constrained {
		level = Balanced
	}
	balanced := ClientParams{
		Level:            Balanced,
		IdleGap:          5 * time.Second,
		EpisodeSpacing:   15 * time.Second,
		EpisodeMin:       6,
		EpisodeMax:       30,
		WindowMin:        400 * time.Millisecond,
		WindowMax:        2500 * time.Millisecond,
		RequestMin:       30,
		RequestMax:       200,
		RequestWindowMin: 500 * time.Millisecond,
		RequestWindowMax: 3 * time.Second,
		BluntProbability: 0.25,
		BluntPerSecond:   2,
		BluntUpMin:       0,
		BluntUpMax:       2,
		BluntRequestMin:  2,
		BluntRequestMax:  6,
		Alpha:            0.15,
		C0:               152 << 10,
		Cmax:             608 << 10,
		PacketsPerSecond: 64,
		BytesPerSecond:   48 << 10,
		MicroBurst:       4,
	}
	if level == Balanced {
		return balanced
	}
	strong := ClientParams{
		Level:            Strong,
		IdleGap:          2 * time.Second,
		EpisodeSpacing:   5 * time.Second,
		EpisodeMin:       20,
		EpisodeMax:       100,
		WindowMin:        400 * time.Millisecond,
		WindowMax:        5 * time.Second,
		RequestMin:       120,
		RequestMax:       700,
		RequestWindowMin: 500 * time.Millisecond,
		RequestWindowMax: 7 * time.Second,
		BluntProbability: 1,
		BluntPerSecond:   8,
		BluntUpMin:       1,
		BluntUpMax:       4,
		BluntRequestMin:  4,
		BluntRequestMax:  16,
		AGF:              true,
		MaxJitter:        20 * time.Millisecond,
		Alpha:            0.85,
		C0:               896 << 10,
		Cmax:             3584 << 10,
		PacketsPerSecond: 256,
		BytesPerSecond:   192 << 10,
		MicroBurst:       8,
	}
	if expensive {
		strong.RequestMin, strong.RequestMax = balanced.RequestMin, balanced.RequestMax
		strong.RequestWindowMin, strong.RequestWindowMax = balanced.RequestWindowMin, balanced.RequestWindowMax
	}
	return strong
}

// RelayParams are the relay's caps at one granted level. The relay holds no
// budget: it executes the client's requests within these caps and the
// operator's limit for all sessions together.
type RelayParams struct {
	Level Level
	// MaxCount is the most envelopes one request schedules; MaxOutstanding
	// the most scheduled and not yet sent.
	MaxCount, MaxOutstanding int
	// MaxWindow and MaxDelay are the longest window and delay honoured.
	MaxWindow, MaxDelay time.Duration
	// AGF enables downstream gap filling; MaxJitter is the delay line's
	// largest added delay (0: none).
	AGF       bool
	MaxJitter time.Duration
	// KeepaliveDelay is the largest delay of a downstream WireGuard
	// keepalive.
	KeepaliveDelay time.Duration
	// PacketsPerSecond and BytesPerSecond cap one session's cover.
	PacketsPerSecond, BytesPerSecond int
	// MicroBurst is the most cover envelopes sent back to back.
	MicroBurst int
}

// Relay returns the relay's parameters for the granted level, or the zero
// value for Off.
func Relay(granted Level) RelayParams {
	switch granted {
	case Balanced:
		return RelayParams{
			Level: Balanced, MaxCount: 300, MaxOutstanding: 600,
			MaxWindow: 10 * time.Second, MaxDelay: 5 * time.Second,
			KeepaliveDelay:   2500 * time.Millisecond,
			PacketsPerSecond: 256, BytesPerSecond: 256 << 10, MicroBurst: 4,
		}
	case Strong:
		return RelayParams{
			Level: Strong, MaxCount: 1000, MaxOutstanding: 2000,
			MaxWindow: 10 * time.Second, MaxDelay: 5 * time.Second,
			AGF: true, MaxJitter: 20 * time.Millisecond,
			KeepaliveDelay:   2500 * time.Millisecond,
			PacketsPerSecond: 1000, BytesPerSecond: 1 << 20, MicroBurst: 8,
		}
	default:
		return RelayParams{}
	}
}
