package mobile

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Experimental features: the catalogue behind 设置 › 通用 › 实验性功能 (ROADMAP16 decision 30, owner decision D-05)
// and the one switchboard the tunnel extension sets before the engine starts.
//
// Every feature whose only evidence is a lab oracle or an emulator ships here, off by default, until the owner's
// field A/B (实验性功能 › 对比测试) promotes it. The catalogue lists only features whose code has landed: a track that
// lands an EXP item adds its entry (the app track owns this file), and the app shows exactly what ExperimentalList
// returns, in that order. Nothing here is stored: the app keeps the user's choices in the saved VPN configuration,
// and the extension hands them to ExperimentalSet at every start, so a feature is on only for the connection it was
// started with.

// experiment is one row of the 实验性功能 page.
type experiment struct {
	// ID is stable: the app saves it in the VPN configuration and the extension passes it back. An id is never
	// reused for another feature, even after its feature is withdrawn: a saved configuration may still name it.
	ID string `json:"id"`
	// Title is the row's label; Detail its one-line description.
	Title  string `json:"title"`
	Detail string `json:"detail"`
	// Info is the ⓘ text: what it does, what it costs and what it does not do (honest claims).
	Info string `json:"info"`
	// Memory says what the feature keeps, and that it keeps it in memory only (DESIGN13 §10.1: 每项注明它在内存里保留什么).
	Memory string `json:"memory"`
	// Section groups the rows: 连接, 隐私 or 诊断.
	Section string `json:"section"`
	// Requires lists the conditions the saved configuration must meet (experimentNeeds…). The app shows the row off
	// and explains why while one is missing; ExperimentalSet keeps the feature off.
	Requires []string `json:"requires"`
	// RelayBit is the negotiation bit the relay must grant (core/REGISTRY.md NEG bits), or -1 when the feature needs
	// nothing from the relay.
	RelayBit int `json:"relayBit"`
	// FailsClosed marks a feature that blocks traffic rather than fall back when it cannot work. Such a feature never
	// takes part in 对比测试: an A/B arm must never be weaker than what the user chose, nor block traffic beyond
	// holding it while a connection is being made (提前安装隧道设置's arm B does that, and 对比测试 says so).
	FailsClosed bool `json:"failsClosed"`
	// Comparable marks a feature 对比测试 may alternate against today's behaviour.
	Comparable bool `json:"comparable"`
	// DefaultOn (the Solomon push, lead 2026-12-07): the feature is on unless the saved list turns it off with
	// "no-<id>", wherever its requirements and exclusions allow (高安全 and 智能 exclusions still hold). The final
	// measurement sets which rows keep it.
	DefaultOn bool `json:"defaultOn"`
	// Profile is true for a feature the configuration carries in its own field (the extension passes it to the
	// engine as a start parameter) rather than through ExperimentalSet.
	Profile bool `json:"profile"`
	// Excludes lists conditions under which the feature is never on (experimentHighSecurity, experimentNeedsSmart);
	// Locked is what the app shows while one of them holds.
	Excludes []string `json:"excludes"`
	Locked   string   `json:"locked"`
	// ModeExcludes is Excludes once the app has called SetSolomonMode (solomon_mode.go): 智能 no longer runs as
	// 高安全, so rows that excluded it for that reason alone run in it. ExperimentalList fills it.
	ModeExcludes []string `json:"modeExcludes"`
	// Choices makes the row a picker rather than a switch: the first choice is today's behaviour and has no id;
	// each other choice has an id of its own ("<feature id>-<choice>"), which the configuration saves and
	// 对比测试's arm adds like a switch's id. At most one choice of a picker is on.
	Choices []experimentChoice `json:"choices"`

	// order places the row on the page (ascending).
	order int
	// engine points at whether the engine takes the feature as a start parameter (the extension reads it from
	// ExperimentalSet's result and calls the engine's setter): every picker, and a switch without a seam. Such a
	// row is listed only once *engine is true.
	engine *bool
	// apply points at the feature's switch: the seam its owning code fills in (see experimental_*.go). A feature is
	// listed only once *apply is set, so the page never shows a switch that does nothing. Profile features have none.
	apply *func(on bool)
}

// experimentDefaults applies the rows' DefaultOn (true except in tests of the explicit choice and arm rules, which
// turn it off with withoutExperimentDefaults).
var experimentDefaults = func() *atomic.Bool { b := new(atomic.Bool); b.Store(true); return b }()

// Sections of the page, in order.
const (
	experimentSectionConnection = "连接"
	experimentSectionPrivacy    = "隐私"
	experimentSectionDiagnosis  = "诊断"
)

// Requirement keys, and the conditions ExperimentalSet receives.
const (
	experimentNeedsCuven  = "cuven"  // Cuven Solomon (WireGuard), not Hysteria 2
	experimentNeedsSmart  = "smart"  // 智能模式
	experimentNeedsHTTPS3 = "https3" // Cuven Solomon over the HTTPS/3 carrier
	experimentNeedsRawUDP = "rawudp" // Cuven Solomon over raw UDP
	experimentNeedsRome   = "rome"   // Cuven Rome
	// experimentHighSecurity is a condition, never a requirement: 高安全模式 is on, so no 对比测试 arm is accepted.
	experimentHighSecurity = "high"
	// experimentFallback is a condition only exclusions name: the configuration has a second profile (automatic
	// fallback or a smart pair), so the settings may change with it.
	experimentFallback = "fallback"
)

var experimentConditions = map[string]bool{
	experimentNeedsCuven: true, experimentNeedsSmart: true, experimentNeedsHTTPS3: true, experimentNeedsRawUDP: true,
	experimentNeedsRome:    true,
	experimentHighSecurity: true,
	experimentFallback:     true,
}

// experimentChoice is one option of a picker row.
type experimentChoice struct {
	// ID is "" for the first choice (today's behaviour), otherwise "<feature id>-<choice>".
	ID    string `json:"id"`
	Title string `json:"title"`
	// Armable says 对比测试 may take the choice as arm B: false while the choice runs today's behaviour
	// anyway (a gate not passed), so a run could only measure "no difference". The app leaves such a choice
	// out of the candidates and ExperimentalSet refuses it as an arm; the user may still choose it.
	Armable bool `json:"armable"`
}

// experimentNoRelayBit marks a feature the relay does not take part in.
const experimentNoRelayBit = -1

// experimentShaping is the size shaper of SPEC11 §3.2 (StartWireGuard's shaping parameter, VPNProfile
// experimentalShaping). It moved here from 隐私与流量 with decision 30.
const experimentShaping = "shaping"

// experiments is the catalogue. Features register themselves (registerExperiment) from their own files; the page
// lists them by order.
var experiments = []experiment{
	{
		ID:          experimentShaping,
		Title:       "报文大小整形",
		Detail:      "在默认填充之上由神经网络加大；模型无法加载时连接失败",
		Info:        "先按默认桶填充选出每个报文的大小，再由小型神经网络决定是否加大，报文不会小于默认填充。不改变时序和包数，效果未经验证。模型无法加载时连接失败。",
		Memory:      "不保留任何数据：只读取内置或已启用的整形模型。",
		Section:     experimentSectionConnection,
		Requires:    []string{experimentNeedsCuven, experimentNeedsSmart},
		RelayBit:    experimentNoRelayBit,
		FailsClosed: true,
		Profile:     true,
		order:       10,
	},
}

// registerExperiment adds a feature to the catalogue, from an init function.
func registerExperiment(e experiment) {
	experiments = append(experiments, e)
	sort.SliceStable(experiments, func(i, j int) bool { return experiments[i].order < experiments[j].order })
}

// experimentsReachExtension says the tunnel extension hands every start to ExperimentalSet (D13-EXT,
// PacketTunnelProvider.begin), so a wired switch acts in the extension too; without it no switch feature is listed.
var experimentsReachExtension = true

// listed reports whether the page shows e: a profile feature, or one whose switch is wired in the core and reached
// by the extension.
func (e experiment) listed() bool {
	if e.Profile {
		return true
	}
	if e.Choices != nil || e.engine != nil {
		return experimentsReachExtension && e.engine != nil && *e.engine
	}
	return experimentsReachExtension && e.apply != nil && *e.apply != nil
}

// experimentsActive holds the ids the extension set for this connection. experimentsSetMu makes each
// ExperimentalSet, switches included, one step.
var (
	experimentsMu     sync.RWMutex
	experimentsSetMu  sync.Mutex
	experimentsActive = map[string]bool{}
)

// ExperimentalList returns the 实验性功能 catalogue as a JSON array, in page order:
//
//	[{"id":"shaping","title":"报文大小整形","detail":"…","info":"…","memory":"…","section":"连接",
//	  "requires":["cuven","smart"],"relayBit":-1,"failsClosed":true,"comparable":false,"profile":true}]
//
// It lists only features whose code is in this build and wired.
func ExperimentalList() string {
	quiet()
	listed := []experiment{}
	for _, e := range experiments {
		if e.listed() {
			e.ModeExcludes = e.modeExcludes()
			listed = append(listed, e)
		}
	}
	return marshalJSON(listed, "[]")
}

// ExperimentalSet turns on, for the connection about to start, exactly the features it accepts and turns every
// other one off, calling each feature's switch. The tunnel extension calls it before the engine starts, and the app
// at launch and after each save (enrollment and the relay speed test run in the app process). saved holds the ids
// (comma-separated) of the saved configuration; arm the ids 对比测试's arm B adds to this connection only;
// conditions the keys the configuration meets ("cuven,smart,https3", plus "high" in 高安全模式). The core enforces the
// rules itself rather than trust the app:
//   - unknown ids (saved by a newer app), unwired features and features carried in a field of their own are ignored,
//     so an id can never turn on something this build does not have;
//   - a feature whose requirements the configuration does not meet stays off;
//   - an arm id is accepted only for a feature marked Comparable and never for a FailsClosed one, and never in
//     高安全模式, so an A/B arm never makes a connection weaker than the user chose; it may hold traffic while the
//     connection is being made (提前安装隧道设置), never block it beyond that.
//
// A picker turns on at most one of its choices: the saved one when exactly one is saved, otherwise (today's
// behaviour saved) the arm's under the arm rule; its exclusions (高安全模式 for 隧道拥塞控制) keep it on today's
// behaviour. The extension hands the choice to the engine as a start parameter.
//
// It returns the ids now on, comma-separated in catalogue order.
func ExperimentalSet(saved, arm, conditions string) string {
	quiet()
	experimentsSetMu.Lock()
	defer experimentsSetMu.Unlock()
	lastExperimentalSet.mu.Lock()
	lastExperimentalSet.called, lastExperimentalSet.args = true, [3]string{saved, arm, conditions}
	lastExperimentalSet.mu.Unlock()
	fromSaved, fromArm := experimentIDs(saved), experimentIDs(arm)
	met := map[string]bool{}
	for c := range experimentIDs(conditions) {
		if experimentConditions[c] {
			met[c] = true
		}
	}
	// SetSolomonMode (solomon_mode.go): the mode is a condition too, the strictest one winning, and rows that
	// excluded 智能 only because it ran as 高安全 run in it.
	modeSet := solomonModeSet()
	switch solomonMode.Load() {
	case solomonModeHigh:
		met[experimentHighSecurity] = true
	case solomonModeSmart:
		met[experimentNeedsSmart] = true
	}
	experimentsSmart.Store(met[experimentNeedsSmart])
	experimentsHigh.Store(met[experimentHighSecurity])
	active := map[string]bool{}
	var on []string
	for _, e := range experiments {
		if e.Profile || !e.listed() {
			continue
		}
		if modeSet {
			e.Excludes = e.modeExcludes()
		}
		armable := e.Comparable && !e.FailsClosed && !met[experimentHighSecurity]
		if e.Choices != nil {
			// The saved choice, when exactly one is saved; otherwise the arm's, only from today's behaviour.
			choice := experimentChoiceOf(e, fromSaved)
			if choice == "" && experimentChoiceCount(e, fromSaved) == 0 && armable {
				if arm := experimentChoiceOf(e, fromArm); experimentChoiceArmable(e, arm) {
					choice = arm
				}
			}
			if choice != "" && experimentMeets(e, met) {
				active[choice] = true
				on = append(on, choice)
			}
			continue
		}
		wanted := fromSaved[e.ID] || (fromArm[e.ID] && armable) ||
			(e.DefaultOn && experimentDefaults.Load() && !fromSaved["no-"+e.ID])
		enabled := wanted && experimentMeets(e, met)
		if e.apply != nil {
			(*e.apply)(enabled)
		}
		if enabled {
			active[e.ID] = true
			on = append(on, e.ID)
		}
	}
	experimentsMu.Lock()
	experimentsActive = active
	experimentsMu.Unlock()
	return strings.Join(on, ",")
}

func experimentIDs(list string) map[string]bool {
	ids := map[string]bool{}
	for _, id := range strings.Split(list, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids[id] = true
		}
	}
	return ids
}

// experimentMeets reports whether the configuration meets every requirement of e and none of its exclusions. An
// unknown requirement is never met.
func experimentMeets(e experiment, met map[string]bool) bool {
	for _, need := range e.Requires {
		if !met[need] {
			return false
		}
	}
	for _, not := range e.Excludes {
		if met[not] {
			return false
		}
	}
	return true
}

// experimentChoiceCount counts the choices of picker e among ids.
func experimentChoiceCount(e experiment, ids map[string]bool) int {
	n := 0
	for _, c := range e.Choices {
		if c.ID != "" && ids[c.ID] {
			n++
		}
	}
	return n
}

// experimentChoiceOf returns the one choice of picker e among ids, or "" when there is none or more than one (a
// conflict keeps today's behaviour).
func experimentChoiceOf(e experiment, ids map[string]bool) string {
	if experimentChoiceCount(e, ids) != 1 {
		return ""
	}
	for _, c := range e.Choices {
		if c.ID != "" && ids[c.ID] {
			return c.ID
		}
	}
	return ""
}

// experimentChoiceArmable reports whether choice id of picker e may be an arm.
func experimentChoiceArmable(e experiment, id string) bool {
	for _, c := range e.Choices {
		if c.ID == id {
			return id != "" && c.Armable
		}
	}
	return false
}

// experimentOn reports whether the extension turned the feature on for this connection. Code that wires an EXP
// feature asks here (or receives the answer through its switch) and keeps today's behaviour when it is off.
func experimentOn(id string) bool {
	experimentsMu.RLock()
	defer experimentsMu.RUnlock()
	return experimentsActive[id]
}
