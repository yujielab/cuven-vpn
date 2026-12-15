//go:build fieldlab && advlab && linux

package matrix

import (
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
	"github.com/yujielab/cuven-vpn/core/mobile"
)

// The 智能 row's engine configuration is the app's for 智能模式: SetSolomonMode("smart") without highSecurity, the app's
// ExperimentalSet conditions (ExperimentalStart.conditions: "cuven", "https3", "smart"; no "high"), the same
// ExperimentalSet result, and no TCP or UDP termination asked for (their switches left out with a note).
func TestSmartRowIsTheAppsSmart(t *testing.T) {
	keys := "obf:1,transport:0,cc:0,smart:1," +
		"env:CUVEN_SPECULATIVE=1,env:CUVEN_SPECULATIVE_GRANTED=1,relay:-tcp-termination-speculative," +
		"relay:-handshake-replay,env:CUVEN_TERM_WATCH=1,exp:idle-keepers,exp:tcp-term,exp:udp-term," +
		"relay:-tcp-termination-readahead,env:CUVEN_R18_LEANWIRE=1,env:CUVEN_R18_UDPTERM=1,relay:-udp-termination," +
		"env:CUVEN_R18_UDPFEC=1,relay:-udp-termination-fec"
	rows, err := ParseSolomon("智能 all="+keys, "relay")
	if err != nil {
		t.Fatal(err)
	}
	m := rows[0].(speed.Solomon).Mode
	if !m.Smart || m.HighSecurity || !m.AppExperiments {
		t.Fatalf("mode: smart %v, highSecurity %v, app experiments %v", m.Smart, m.HighSecurity, m.AppExperiments)
	}
	if got := speed.SolomonConditions(m); got != "cuven,https3,smart" {
		t.Fatalf("conditions %q, want the app's cuven,https3,smart", got)
	}
	for _, env := range m.Env {
		for _, refused := range []string{"CUVEN_R18_UDPTERM", "CUVEN_R18_UDPFEC", "CUVEN_SPECULATIVE", "CUVEN_TERM_WATCH"} {
			if strings.HasPrefix(env, refused+"=") {
				t.Errorf("env %s kept", env)
			}
		}
	}
	if !slices.Contains(m.Env, "CUVEN_R18_LEANWIRE=1") || !slices.Contains(m.RelayArgs, "-handshake-replay") {
		t.Errorf("a key 智能 allows was left out: env %v, relay %v", m.Env, m.RelayArgs)
	}
	for _, refused := range []string{"-udp-termination", "-udp-termination-fec", "-tcp-termination-speculative",
		"-tcp-termination-readahead"} {
		if slices.Contains(m.RelayArgs, refused) {
			t.Errorf("relay %s kept", refused)
		}
	}
	if m.ExperimentsSaved != "idle-keepers" {
		t.Errorf("saved %q, want idle-keepers alone", m.ExperimentsSaved)
	}
	// The same ExperimentalSet result as the app's call for this profile: the row's saved list plus the ids the
	// row left out, under the app's conditions, turn on the same features; none of them terminates.
	if err := mobile.SetSolomonMode("smart"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mobile.SetSolomonMode(""); mobile.ExperimentalSet("", "", "") })
	app := mobile.ExperimentalSet("idle-keepers,tcp-term,udp-term", "", "cuven,https3,smart")
	lab := mobile.ExperimentalSet(m.ExperimentsSaved, "", speed.SolomonConditions(m))
	if app != lab {
		t.Fatalf("ExperimentalSet: app %q, lab %q", app, lab)
	}
	for _, id := range strings.Split(lab, ",") {
		if id == "tcp-term" || id == "udp-term" {
			t.Fatalf("ExperimentalSet turned %s on in 智能", id)
		}
	}
	// 智能 is no longer 高安全: the defaults it does not exclude run (mobile/solomon_mode.go smartAdmitted).
	for _, id := range []string{"fast-resume", "ack-shape"} {
		if !slices.Contains(strings.Split(lab, ","), id) {
			t.Errorf("%s off in 智能: %q", id, lab)
		}
	}
}
