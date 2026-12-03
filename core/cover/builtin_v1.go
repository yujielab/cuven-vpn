package cover

import (
	"sync"
	"time"
)

// The built-in machines v1: the cover engine of stages 4–11 (SPEC4 §7.2) written as CMR programs. Their constants
// come from Client and Relay, so the parameter tables stay the one place the levels are defined. With one seed they
// reproduce, byte for byte, the schedules of the Go code they replaced (golden traces in wg and cuventransport).
// They are compiled in and cannot be removed: a cover-machine module only adds or replaces machines through the
// same validator, and while a client runs these its `cm=` digest is to be zeros (WP-NEG).

// Constant slots of the client FRONT machine.
const (
	frontIdleGap = iota
	frontSpacing
	frontEpisodeMin
	frontEpisodeMax
	frontWindowMin
	frontWindowMax
	frontRequestMin
	frontRequestMax
	frontRequestWindowMin
	frontRequestWindowMax
	frontConsts
)

// Constant slots of the client blunting machine.
const (
	bluntPerSecond = iota
	bluntProbability
	bluntUpMin
	bluntUpMax
	bluntRequestMin
	bluntRequestMax
	bluntStrong
	bluntDefaultSRTT
	bluntHalf    // 0.5 in ‰.
	bluntOneHalf // 1.5.
	bluntOne     // 1.
	bluntTwo     // 2.
	bluntThree   // 3.
	bluntConsts
)

// Constant slots of the relay request machine.
const (
	relayMaxCount = iota
	relayMaxDelay
	relayMaxWindow
	relayConsts
)

// clientProfileParams returns the client parameters of each profile, in profile order.
func clientProfileParams() [3]ClientParams {
	return [3]ClientParams{Client(Balanced, false, false), Client(Strong, false, false), Client(Strong, true, false)}
}

// frontEpisode is the body shared by the idle and the connect handler: PlanEpisode and Events of the engine v0.
var frontEpisode = []Op{
	{Code: OpUniform, A: Reg(2), B: Const(frontEpisodeMin), C: Const(frontEpisodeMax)},
	{Code: OpUniform, A: Reg(3), B: Const(frontWindowMin), C: Const(frontWindowMax)},
	{Code: OpOffsets, Kind: DistRayleigh, A: Reg(2), B: Reg(3)},
	{Code: OpClasses, A: Imm(0)},
	{Code: OpUniform, A: Reg(4), B: Const(frontRequestMin), C: Const(frontRequestMax)},
	{Code: OpUniform, A: Reg(5), B: Const(frontRequestWindowMin), C: Const(frontRequestWindowMax)},
	{Code: OpRequest, Kind: uint8(MixLarge), A: Reg(4), B: Reg(5), C: Imm(0)},
	{Code: OpEmit, A: Imm(0)},
}

func builtinFront() Machine {
	m := Machine{Name: "front-v1", Side: SideClient, Profiles: 0b111, States: 1}
	for _, p := range clientProfileParams() {
		c := make([]int64, frontConsts)
		c[frontIdleGap], c[frontSpacing] = int64(p.IdleGap), int64(p.EpisodeSpacing)
		c[frontEpisodeMin], c[frontEpisodeMax] = int64(p.EpisodeMin), int64(p.EpisodeMax)
		c[frontWindowMin], c[frontWindowMax] = int64(p.WindowMin), int64(p.WindowMax)
		c[frontRequestMin], c[frontRequestMax] = int64(p.RequestMin), int64(p.RequestMax)
		c[frontRequestWindowMin], c[frontRequestWindowMax] = int64(p.RequestWindowMin), int64(p.RequestWindowMax)
		m.Consts = append(m.Consts, c)
	}
	// EpisodeClass: 50 % real-sized, 25 % large, 25 % small.
	m.Dists = []ClassDist{{N: 4, Bins: []ClassBin{{2, ClassReal}, {3, ClassLarge}, {4, ClassSmall}}}}
	// Register 0 holds the tick of the last after-idle episode.
	idle := []Op{
		{Code: OpGuard, Kind: CmpGE, A: In(InSilence), B: Const(frontIdleGap)},
		{Code: OpGuard, Kind: CmpGT, A: In(InRoom), B: Imm(0)},
		{Code: OpSkipIf, Kind: CmpEQ, A: Reg(0), B: Imm(0), C: Imm(2)},
		{Code: OpSub, A: Reg(1), B: In(InNow), C: Reg(0)},
		{Code: OpGuard, Kind: CmpGE, A: Reg(1), B: Const(frontSpacing)},
		{Code: OpMov, A: Reg(0), B: In(InNow)},
	}
	connect := []Op{
		{Code: OpGuard, Kind: CmpGT, A: In(InRoom), B: Imm(0)},
		{Code: OpEngine, Kind: HookConnectEpisode},
	}
	m.Handlers = []Handler{
		{Event: EvIdleEnd, States: 1, Ops: append(idle, frontEpisode...)},
		{Event: EvCarrierUp, States: 1, Ops: append(connect, frontEpisode...)},
	}
	return m
}

func builtinBlunt() Machine {
	m := Machine{Name: "blunt-v1", Side: SideClient, Profiles: 0b111, States: 1}
	for _, p := range clientProfileParams() {
		c := make([]int64, bluntConsts)
		c[bluntPerSecond] = int64(p.BluntPerSecond)
		c[bluntProbability] = int64(p.BluntProbability * 1e6)
		c[bluntUpMin], c[bluntUpMax] = int64(p.BluntUpMin), int64(p.BluntUpMax)
		c[bluntRequestMin], c[bluntRequestMax] = int64(p.BluntRequestMin), int64(p.BluntRequestMax)
		if p.Level == Strong {
			c[bluntStrong] = 1
		}
		c[bluntDefaultSRTT] = int64(DefaultSRTT)
		c[bluntHalf], c[bluntOneHalf], c[bluntOne], c[bluntTwo], c[bluntThree] = 500, 1500, 1000, 2000, 3000
		m.Consts = append(m.Consts, c)
	}
	// BluntClass: ClientHello-sized or small, half each.
	m.Dists = []ClassDist{{N: 2, Bins: []ClassBin{{1, ClassHello}, {2, ClassSmall}}}}
	// R0 srtt, R1 upstream dummies, R2 their window, R3 requested count, R4 request delay, R5 request window.
	m.Handlers = []Handler{{Event: EvFlowStart, States: 1, Ops: []Op{
		{Code: OpGuard, Kind: CmpGT, A: In(InRoom), B: Imm(0)},
		{Code: OpGuard, Kind: CmpGT, A: Const(bluntPerSecond), B: Imm(0)},
		{Code: OpChance, A: Const(bluntProbability)},
		{Code: OpRate, Kind: 0, A: Const(bluntPerSecond)},
		{Code: OpDefault, A: Reg(0), B: In(InSRTT), C: Const(bluntDefaultSRTT)},
		{Code: OpUniform, A: Reg(1), B: Const(bluntUpMin), C: Const(bluntUpMax)},
		{Code: OpMul, A: Reg(2), B: Reg(0), C: Imm(2)},
		{Code: OpUniform, A: Reg(3), B: Const(bluntRequestMin), C: Const(bluntRequestMax)},
		{Code: OpSkipIf, Kind: CmpEQ, A: Const(bluntStrong), B: Imm(0), C: Imm(7)},
		// 强: delay around the inner RTT when known, window up to three RTTs.
		{Code: OpSkipIf, Kind: CmpLE, A: In(InInnerRTT), B: Imm(0), C: Imm(2)},
		{Code: OpScale, A: Reg(4), B: In(InInnerRTT), C: Const(bluntHalf), D: Const(bluntOneHalf)},
		{Code: OpSkipIf, Kind: CmpAlways, C: Imm(1)},
		{Code: OpScale, A: Reg(4), B: Reg(0), C: Const(bluntOne), D: Const(bluntTwo)},
		{Code: OpMax, A: Reg(6), B: Reg(0), C: In(InInnerRTT)},
		{Code: OpScale, A: Reg(5), B: Reg(6), C: Const(bluntOne), D: Const(bluntThree)},
		{Code: OpSkipIf, Kind: CmpAlways, C: Imm(2)},
		// 平衡: window, then delay, one to two RTTs each.
		{Code: OpScale, A: Reg(5), B: Reg(0), C: Const(bluntOne), D: Const(bluntTwo)},
		{Code: OpScale, A: Reg(4), B: Reg(0), C: Const(bluntOne), D: Const(bluntTwo)},
		{Code: OpOffClass, Kind: DistUniform, A: Reg(1), B: Imm(0), C: Reg(2), D: Imm(0)},
		{Code: OpRequest, Kind: uint8(MixLarge), A: Reg(3), B: Reg(5), C: Reg(4)},
		{Code: OpEmit, A: Imm(0)},
	}}}
	return m
}

// agfFiller is the WTF-PAD-style gap filler of 强 (O §6.4): bins [1,2) … [256,512) ms and infinity.
func agfFiller() GapFiller {
	return GapFiller{
		Base:  time.Millisecond,
		Burst: []uint8{8, 8, 6, 4, 2, 1, 0, 0, 0, 10},
		Gap:   []uint8{0, 1, 2, 4, 6, 6, 4, 2, 1, 12},
	}
}

func builtinGapFill(side Side, profiles uint8) Machine {
	m := Machine{Name: "gapfill-v1", Side: side, Profiles: profiles, States: 1}
	for range side.profiles() {
		m.Consts = append(m.Consts, []int64{})
	}
	m.GapFillers = []GapFiller{agfFiller()}
	m.Handlers = []Handler{
		{Event: EvRealSent, States: 1, Ops: []Op{{Code: OpGapReal, Kind: 0}}},
		{Event: EvTimer, States: 1, Ops: []Op{{Code: OpGapFire, Kind: 0, A: Imm(int(ClassReal))}}},
	}
	return m
}

func builtinRelayRequest() Machine {
	m := Machine{Name: "request-v1", Side: SideRelay, Profiles: 0b11, States: 1}
	for _, level := range []Level{Balanced, Strong} {
		p := Relay(level)
		m.Consts = append(m.Consts, []int64{
			relayMaxCount:  int64(p.MaxCount),
			relayMaxDelay:  int64(p.MaxDelay),
			relayMaxWindow: int64(p.MaxWindow),
		})
	}
	// Mix.Class: one distribution per Mix value, indexed by the request's mix.
	m.Dists = []ClassDist{
		{N: 100, Bins: []ClassBin{{85, ClassLarge}, {100, ClassReal}}},  // MixLarge.
		{N: 100, Bins: []ClassBin{{50, ClassLarge}, {100, ClassSmall}}}, // MixMixed.
		{N: 100, Bins: []ClassBin{{80, ClassSmall}, {100, ClassReal}}},  // MixSmall.
	}
	m.Handlers = []Handler{{Event: EvRequest, States: 1, Ops: []Op{
		{Code: OpMin, A: Reg(0), B: In(InReqCount), C: Const(relayMaxCount)},
		{Code: OpMin, A: Reg(0), B: Reg(0), C: In(InRoom)},
		{Code: OpGuard, Kind: CmpGT, A: Reg(0), B: Imm(0)},
		{Code: OpMin, A: Reg(1), B: In(InReqDelay), C: Const(relayMaxDelay)},
		{Code: OpMin, A: Reg(2), B: In(InReqWindow), C: Const(relayMaxWindow)},
		{Code: OpOffsets, Kind: DistRayleigh, A: Reg(0), B: Reg(2)},
		{Code: OpClasses, A: In(InReqMix)},
		{Code: OpEmit, A: Reg(1)},
	}}}
	return m
}

var (
	builtinOnce   sync.Once
	builtinClient Set
	builtinRelay  Set
)

func buildBuiltins() {
	builtinClient = Set{Side: SideClient, Machines: []Machine{
		builtinFront(), builtinBlunt(), builtinGapFill(SideClient, 1<<ProfileStrong|1<<ProfileStrongExpensive),
	}}
	builtinRelay = Set{Side: SideRelay, Machines: []Machine{
		builtinRelayRequest(), builtinGapFill(SideRelay, 1<<ProfileStrong),
	}}
	for _, s := range []*Set{&builtinClient, &builtinRelay} {
		if err := s.Validate(); err != nil {
			panic(err) // The built-ins are compiled in; TestBuiltinsValid keeps this unreachable.
		}
	}
}

// BuiltinClient returns the client's built-in machines v1. The set is shared and must not be modified.
func BuiltinClient() *Set {
	builtinOnce.Do(buildBuiltins)
	return &builtinClient
}

// BuiltinRelay returns the relay's built-in machines v1. The set is shared and must not be modified.
func BuiltinRelay() *Set {
	builtinOnce.Do(buildBuiltins)
	return &builtinRelay
}
