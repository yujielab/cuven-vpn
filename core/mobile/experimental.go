package mobile

import (
	"strings"
	"sync"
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
	// Requires lists the conditions the saved configuration must meet: "cuven" (Cuven Solomon), "smart" (智能模式).
	// The app shows the row off and explains why while one is missing.
	Requires []string `json:"requires"`
	// RelayBit is the negotiation bit the relay must grant (core/REGISTRY.md NEG bits), or -1 when the feature needs
	// nothing from the relay.
	RelayBit int `json:"relayBit"`
	// FailsClosed marks a feature that blocks traffic rather than fall back when it cannot work. Such a feature never
	// takes part in 对比测试: an A/B arm must never be stricter or weaker than what the user chose.
	FailsClosed bool `json:"failsClosed"`
	// Comparable marks a feature 对比测试 may alternate against today's behaviour.
	Comparable bool `json:"comparable"`
	// Profile is true for a feature the configuration carries in its own field (the extension passes it to the
	// engine as a start parameter) rather than through ExperimentalSet.
	Profile bool `json:"profile"`
}

// Sections of the page, in order.
const (
	experimentSectionConnection = "连接"
	experimentSectionPrivacy    = "隐私"
	experimentSectionDiagnosis  = "诊断"
)

// Requirement keys.
const (
	experimentNeedsCuven = "cuven"
	experimentNeedsSmart = "smart"
)

// experimentNoRelayBit marks a feature the relay does not take part in.
const experimentNoRelayBit = -1

// experimentShaping is the size shaper of SPEC11 §3.2 (StartWireGuard's shaping parameter, VPNProfile
// experimentalShaping). It moved here from 隐私与流量 with decision 30.
const experimentShaping = "shaping"

// experiments is the catalogue, in page order.
var experiments = []experiment{
	{
		ID:          experimentShaping,
		Title:       "报文大小整形",
		Detail:      "神经网络决定填充大小；模型无法加载时连接失败",
		Info:        "由小型神经网络选择每个报文填充后的大小，不改变时序和总流量，效果未经验证。模型无法加载时连接失败。",
		Memory:      "不保留任何数据：只读取内置或已启用的整形模型。",
		Section:     experimentSectionConnection,
		Requires:    []string{experimentNeedsCuven, experimentNeedsSmart},
		RelayBit:    experimentNoRelayBit,
		FailsClosed: true,
		Profile:     true,
	},
}

// experimentsActive holds the ids the extension set for this connection.
var (
	experimentsMu     sync.RWMutex
	experimentsActive = map[string]bool{}
)

// ExperimentalList returns the 实验性功能 catalogue as a JSON array, in page order:
//
//	[{"id":"shaping","title":"报文大小整形","detail":"…","info":"…","memory":"…","section":"连接",
//	  "requires":["cuven","smart"],"relayBit":-1,"failsClosed":true,"comparable":false,"profile":true}]
//
// It lists only features whose code is in this build.
func ExperimentalList() string {
	quiet()
	return marshalJSON(experiments, "[]")
}

// ExperimentalSet turns on, for the connection about to start, exactly the features it accepts and turns every
// other one off. The tunnel extension calls it before the engine starts with saved, the ids (comma-separated) of the
// saved configuration, and arm, the ids 对比测试's arm B adds to this connection only; cuven and smart describe the
// configuration (Cuven Solomon, 智能模式). The core enforces the rules itself rather than trust the app:
//   - unknown ids (saved by a newer app) and features carried in a field of their own are ignored, so an id can never
//     turn on something this build does not have;
//   - a feature whose requirements the configuration does not meet stays off;
//   - an arm id is accepted only for a feature marked Comparable and never for a FailsClosed one, so an A/B arm
//     cannot make a connection stricter or weaker than the user chose.
//
// It returns the ids now on, comma-separated in catalogue order.
func ExperimentalSet(saved, arm string, cuven, smart bool) string {
	quiet()
	fromSaved, fromArm := experimentIDs(saved), experimentIDs(arm)
	active := map[string]bool{}
	var on []string
	for _, e := range experiments {
		wanted := fromSaved[e.ID] || (fromArm[e.ID] && e.Comparable && !e.FailsClosed)
		if !wanted || e.Profile || !experimentMeets(e, cuven, smart) {
			continue
		}
		active[e.ID] = true
		on = append(on, e.ID)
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

// experimentMeets reports whether the configuration meets every requirement of e. An unknown requirement is never
// met.
func experimentMeets(e experiment, cuven, smart bool) bool {
	for _, need := range e.Requires {
		switch {
		case need == experimentNeedsCuven && cuven, need == experimentNeedsSmart && smart:
		default:
			return false
		}
	}
	return true
}

// experimentOn reports whether the extension turned the feature on for this connection. Code that wires an EXP
// feature asks here (or receives the answer through the engine's start options) and keeps today's behaviour when it
// is off.
func experimentOn(id string) bool {
	experimentsMu.RLock()
	defer experimentsMu.RUnlock()
	return experimentsActive[id]
}
