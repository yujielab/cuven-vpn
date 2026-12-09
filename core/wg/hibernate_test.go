package wg

import (
	"testing"
	"time"
)

// TestHibernation: with the switch on, an idle tunnel closes its carrier and the first inner packet brings it back,
// a held transport message and a held handshake initiation alike (wg.EnableHibernation, off by default).
func TestHibernation(t *testing.T) {
	was, wasAfter := hibernation.Load(), hibernateAfter()
	EnableHibernation(true)
	setHibernateAfter(2 * time.Second)
	t.Cleanup(func() { EnableHibernation(was); setHibernateAfter(wasAfter) })
	for _, rekey := range []bool{false, true} {
		took := hibernateOnce(t, rekey)
		t.Logf("rekey %v: the first packet after hibernation took %v", rekey, took)
	}
}

// TestHibernationOffByDefault: hibernation is held (off: a sleeping tunnel cannot receive); the idle keepers are
// built in (builtin.go), and the lab's kill-switch turns them off.
func TestHibernationOffByDefault(t *testing.T) {
	if hibernation.Load() {
		t.Fatal("hibernation is on by default")
	}
	t.Cleanup(func() { applyBuiltins("") })
	applyBuiltins("")
	if !idleKeepers.Load() {
		t.Fatal("idle keepers are off by default")
	}
	applyBuiltins("gap-hold+idle-keepers")
	if idleKeepers.Load() || gapHoldOn.Load() || !termWatch.Load() {
		t.Fatal("CUVEN_LAB_OFF did not turn exactly the named built-ins off")
	}
}

// TestIdleEnvSwitches: the lab's env switches turn hibernation and the idle keepers on; unset or 0 leaves them off.
func TestIdleEnvSwitches(t *testing.T) {
	was, wasAfter, wasKeepers := hibernation.Load(), hibernateAfter(), idleKeepers.Load()
	t.Cleanup(func() { EnableHibernation(was); setHibernateAfter(wasAfter); EnableIdleKeepers(wasKeepers) })
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	EnableHibernation(false)
	EnableIdleKeepers(false)
	applyIdleEnv(env(map[string]string{"CUVEN_R18_HIBERNATE": "0", "CUVEN_R18_IDLE_KEEPERS": "0"}))
	if hibernation.Load() || idleKeepers.Load() {
		t.Fatal("0 turned a switch on")
	}
	applyIdleEnv(env(map[string]string{"CUVEN_R18_HIBERNATE": "1"}))
	if !hibernation.Load() || hibernateAfter() != wasAfter || idleKeepers.Load() {
		t.Fatalf("CUVEN_R18_HIBERNATE=1: on=%v after=%v keepers=%v", hibernation.Load(), hibernateAfter(), idleKeepers.Load())
	}
	applyIdleEnv(env(map[string]string{"CUVEN_R18_HIBERNATE": "20", "CUVEN_R18_IDLE_KEEPERS": "1"}))
	if hibernateAfter() != 20*time.Second || !idleKeepers.Load() {
		t.Fatalf("CUVEN_R18_HIBERNATE=20: after=%v keepers=%v", hibernateAfter(), idleKeepers.Load())
	}
}
