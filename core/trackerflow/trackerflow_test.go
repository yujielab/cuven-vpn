package trackerflow

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/shield"
)

type always struct{ cat int }

func (a always) Score(*Features) (int, bool) { return a.cat, true }

// beacon plays one small periodic upload to name at time at.
func beacon(r *Recognizer, flow, name uint64, at uint32) {
	r.FlowVerdict(&shield.FlowVerdict{Flow: flow, Name: name, Proto: shield.ProtoTLS, Decision: shield.Passed, HelloBytes: 517, AtMillis: at})
	r.FlowClosed(&shield.FlowClose{Flow: flow, Name: name, Proto: shield.ProtoTLS, Decision: shield.Passed, End: shield.EndFin,
		FirstUpBytes: 900, FirstDownBytes: 300, UpBytes: 1400, DownBytes: 600, UpPackets: 3, DownPackets: 2, Exchanges: 1, DurationMillis: 300})
}

func TestOnlyUnlistedForwardedFlows(t *testing.T) {
	r := New(always{CatAds})
	beacon(r, 1, 11, 1000)
	// Listed, blocked, unchecked (no name) and mismatched closes are not counted.
	r.FlowVerdict(&shield.FlowVerdict{Flow: 2, Name: 12, Decision: shield.Passed, Service: 17})
	r.FlowClosed(&shield.FlowClose{Flow: 2, Name: 12})
	r.FlowVerdict(&shield.FlowVerdict{Flow: 3, Name: 13, Decision: shield.Blocked})
	r.FlowClosed(&shield.FlowClose{Flow: 3, Name: 13})
	r.FlowVerdict(&shield.FlowVerdict{Flow: 4, Name: 0, Decision: shield.Unchecked})
	r.FlowClosed(&shield.FlowClose{Flow: 4})
	r.FlowVerdict(&shield.FlowVerdict{Flow: 5, Name: 15, Decision: shield.Passed})
	r.FlowClosed(&shield.FlowClose{Flow: 5, Name: 99}) // another name in the same slot: ignored, the slot is kept
	r.FlowClosed(&shield.FlowClose{Flow: 5, Name: 15}) // the real close: counted
	counts, scored := r.Counts()
	if counts[CatAds] != 2 || scored != 2 {
		t.Fatalf("counts %v scored %d", counts, scored)
	}
	r.Clear()
	if counts, scored := r.Counts(); counts != [Categories]uint64{} || scored != 0 {
		t.Fatal("Clear kept counts")
	}
	// Without a scorer nothing is counted, and nothing is kept: no open flow, no cadence entry.
	off := New(nil)
	beacon(off, 1, 11, 1000)
	if counts, scored := off.Counts(); counts != [Categories]uint64{} || scored != 0 {
		t.Fatal("an observer without a scorer counted")
	}
	off.FlowVerdict(&shield.FlowVerdict{Flow: 9, Name: 19, Decision: shield.Passed, AtMillis: 2000})
	if off.open != [openSlots]openFlow{} || off.cadence != [cadenceSlots]cadence{} {
		t.Fatal("an observer without a scorer kept name hashes")
	}
}

func TestCadence(t *testing.T) {
	r := New(always{})
	var repeats, regular uint8
	for i := uint32(0); i < 10; i++ {
		repeats, regular = r.observeName(7, 1000+i*30_000)
	}
	if repeats != 10 || regular < 14 {
		t.Fatalf("periodic: repeats %d regularity %d", repeats, regular)
	}
	gaps := []uint32{1000, 90_000, 2_000, 150_000, 500, 60_000, 3_000}
	at := uint32(0)
	for _, g := range gaps {
		at += g
		repeats, regular = r.observeName(8, at)
	}
	if regular > 8 {
		t.Fatalf("irregular: regularity %d", regular)
	}
	// After 10 minutes of silence the entry starts again.
	if repeats, _ = r.observeName(7, 1000+9*30_000+cadenceAge+1); repeats != 1 {
		t.Fatalf("aged entry kept %d", repeats)
	}
}

func TestShortFlowsPerMinute(t *testing.T) {
	r := New(always{})
	for s := uint32(0); s < 30; s++ {
		r.observeShort(s*1000, true)
	}
	if n := r.observeShort(30_000, false); n != 30 {
		t.Fatalf("%d short flows in the minute", n)
	}
	if n := r.observeShort(200_000, false); n != 0 {
		t.Fatalf("%d short flows after two quiet minutes", n)
	}
}

// The rule baseline counts periodic small uploads and not bulk downloads or one-off requests.
func TestBeaconRule(t *testing.T) {
	r := New(BeaconRule{})
	for i := uint32(0); i < 6; i++ {
		beacon(r, uint64(100+i), 21, 5000+i*60_000)
	}
	counts, _ := r.Counts()
	if counts[CatAnalytics] < 3 {
		t.Fatalf("periodic beacons counted %d", counts[CatAnalytics])
	}
	bulk := New(BeaconRule{})
	for i := uint32(0); i < 6; i++ {
		bulk.FlowVerdict(&shield.FlowVerdict{Flow: uint64(200 + i), Name: 22, Decision: shield.Passed, AtMillis: 5000 + i*60_000})
		bulk.FlowClosed(&shield.FlowClose{Flow: uint64(200 + i), Name: 22, UpBytes: 2000, DownBytes: 5 << 20, Exchanges: 40, DurationMillis: 8000})
	}
	if counts, _ := bulk.Counts(); counts[CatAnalytics] != 0 {
		t.Fatalf("bulk downloads counted %d", counts[CatAnalytics])
	}
}

func TestNoAllocations(t *testing.T) {
	r := New(BeaconRule{})
	v := &shield.FlowVerdict{Flow: 1, Name: 2, Decision: shield.Passed}
	c := &shield.FlowClose{Flow: 1, Name: 2, UpBytes: 100, DownBytes: 100}
	if n := testing.AllocsPerRun(1000, func() { v.AtMillis += 1000; r.FlowVerdict(v); r.FlowClosed(c) }); n != 0 {
		t.Fatalf("%v allocations per flow", n)
	}
}

// trackerflow is a leaf: the standard library without networking, and core/shield's types.
func TestImports(t *testing.T) {
	list := func(pkg string) []string {
		out, err := exec.Command("go", "list", "-deps", pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return strings.Fields(string(out))
	}
	// The core packages allowed are the shield's own dependencies (whatever the shield needs), plus tinynn for the
	// learned scorer; nothing may reach the network or start processes.
	allowed := map[string]bool{}
	for _, dep := range list("../shield") {
		allowed[dep] = true
	}
	for _, dep := range list(".") {
		switch {
		case dep == "net" || strings.HasPrefix(dep, "net/") || dep == "os/exec" || dep == "crypto/tls":
			t.Errorf("imports %s", dep)
		case strings.Contains(dep, "cuven-vpn/core/") && !allowed[dep] && !strings.HasSuffix(dep, "/trackerflow") && !strings.HasSuffix(dep, "/tinynn"):
			t.Errorf("imports %s", dep)
		}
	}
}

// BenchmarkFlow: one verdict and one close. Budget (DESIGN12 §3.3): ≤ 2 µs per flow at close, 0 allocations.
func BenchmarkFlow(b *testing.B) {
	r := New(BeaconRule{})
	v := &shield.FlowVerdict{Flow: 1, Name: 2, Decision: shield.Passed}
	c := &shield.FlowClose{Flow: 1, Name: 2, UpBytes: 100, DownBytes: 100}
	b.ReportAllocs()
	for b.Loop() {
		v.AtMillis += 1000
		r.FlowVerdict(v)
		r.FlowClosed(c)
	}
}

// Review cases: out-of-order closes, the uint32 clock wrap, the window, irregular traffic, Clear, slot collisions.
func TestEdgeCases(t *testing.T) {
	r := New(always{})
	// Two parallel connections to one name: the newer closes first; the older close must not reset the cadence.
	for i := uint32(0); i < 6; i++ {
		r.observeName(9, 10_000+i*30_000)
	}
	if repeats, _ := r.observeName(9, 10_000+4*30_000+5); repeats != 7 {
		t.Fatalf("an out-of-order close reset the cadence: %d", repeats)
	}
	// The window is at most cadenceAge from its first flow, even with no idle gap.
	w := New(always{})
	var repeats uint8
	for i := uint32(0); i <= 30; i++ {
		repeats, _ = w.observeName(3, i*30_000)
	}
	if repeats > 21 {
		t.Fatalf("the window grew past ten minutes: %d repeats", repeats)
	}
	// Across the clock wrap, cadence and the short-flow ring keep working.
	wrap := New(always{})
	start := uint32(0xffffffff - 100_000)
	var regular uint8
	for i := uint32(0); i < 8; i++ {
		repeats, regular = wrap.observeName(4, start+i*30_000)
	}
	if repeats != 8 || regular < 14 {
		t.Fatalf("across the wrap: repeats %d regularity %d", repeats, regular)
	}
	var n uint8
	for s := uint32(0); s < 300; s++ {
		n = wrap.observeShort(start+s*1000, true)
	}
	if n < 59 || n > 61 {
		t.Fatalf("short flows per minute across the wrap: %d", n)
	}
	// Very irregular traffic never looks periodic, however long it runs.
	irr := New(always{})
	at := uint32(0)
	for i := 0; i < 7000; i++ {
		if i%2 == 0 {
			at += 1
		} else {
			at += 599_000
		}
		_, regular = irr.observeName(5, at)
		if regular >= 12 && i > 4 {
			t.Fatalf("irregular traffic scored %d at flow %d", regular, i)
		}
	}
	// Clear wipes the scorer's scratch too.
	c := New(always{CatAds})
	c.FlowVerdict(&shield.FlowVerdict{Flow: 1, Name: 2, Decision: shield.Passed, FeatureCount: 1, Features: [shield.MaxNameFeatures]uint16{42}})
	c.FlowClosed(&shield.FlowClose{Flow: 1, Name: 2})
	c.Clear()
	if c.features != (Features{}) {
		t.Fatal("Clear kept the last flow's features")
	}
	// Two open flows in one slot: the later replaces the earlier, which is then never scored (an undercount).
	col := New(always{CatAds})
	col.FlowVerdict(&shield.FlowVerdict{Flow: 1, Name: 2, Decision: shield.Passed})
	col.FlowVerdict(&shield.FlowVerdict{Flow: 1 + openSlots, Name: 3, Decision: shield.Passed})
	col.FlowClosed(&shield.FlowClose{Flow: 1, Name: 2})
	col.FlowClosed(&shield.FlowClose{Flow: 1 + openSlots, Name: 3})
	if _, scored := col.Counts(); scored != 1 {
		t.Fatalf("collision: scored %d", scored)
	}
}

// Entries go ten minutes after their last flow event, however busy the other slots are (DESIGN13 I8).
func TestSweep(t *testing.T) {
	r := New(always{CatAds})
	beacon(r, 1, 5, 1000)
	slot := &r.cadence[5%cadenceSlots]
	if slot.name != 5 {
		t.Fatal("no cadence entry")
	}
	// Two hours of traffic to other names (never slot 5), one flow a minute.
	r.FlowVerdict(&shield.FlowVerdict{Flow: 2, Name: 6, Decision: shield.Passed, AtMillis: 2000}) // stays open, never closed
	for i := uint32(1); i <= 120; i++ {
		name := uint64(1000 + i*cadenceSlots + 7)
		beacon(r, uint64(10+i), name, 1000+i*60_000)
	}
	if *slot != (cadence{}) {
		t.Fatalf("slot of name 5 still held after two hours: %+v", *slot)
	}
	if r.open[2%openSlots].used {
		t.Fatal("an open flow that never closed is still held")
	}
	// A close earlier than the window's first flow, within ten minutes, is a repeat, not a reset.
	e := New(always{})
	e.observeName(4, 100_000)
	e.observeName(4, 130_000)
	if repeats, _ := e.observeName(4, 90_000); repeats != 3 {
		t.Fatalf("an early close reset the history: %d", repeats)
	}
}

// A close reported after newer verdicts carries its flow's last-packet time, behind the clock: it neither moves the
// clock back nor erases the newer entries (the sweep would read the negative age as huge).
func TestAgedCloseKeepsNewerEntries(t *testing.T) {
	r := New(always{CatAds})
	r.FlowVerdict(&shield.FlowVerdict{Flow: 50, Name: 9, Decision: shield.Passed, AtMillis: 541_000})
	beacon(r, 1, 5, 600_000)
	r.FlowVerdict(&shield.FlowVerdict{Flow: 60, Name: 7, Decision: shield.Passed, AtMillis: 600_000})
	// Flow 50 closes now, 59 s behind the newest verdict (its last packet was at 541 s).
	r.FlowClosed(&shield.FlowClose{Flow: 50, Name: 9, Decision: shield.Passed, Exchanges: 1})
	if r.cadence[5%cadenceSlots].name != 5 || !r.open[60%openSlots].used {
		t.Fatal("an aged close erased newer entries")
	}
	if r.clock != 600_300 {
		t.Fatalf("clock %d, want the newest event", r.clock)
	}
	// Across the uint32 wrap: a clock just past zero is ahead of one just below 2^32.
	w := New(always{CatAds})
	beacon(w, 1, 5, ^uint32(0)-100)
	w.advance(200)
	if w.clock != 200 {
		t.Fatalf("clock %d after the wrap", w.clock)
	}
}

// An idle session sweeps through Sweep: ten minutes after the last flow event, nothing keyed is left.
func TestIdleSweep(t *testing.T) {
	r := New(always{CatAds})
	beacon(r, 1, 5, 1000)
	r.FlowVerdict(&shield.FlowVerdict{Flow: 2, Name: 6, Decision: shield.Passed, AtMillis: 1000})
	r.Sweep(1000 + 9*60_000)
	if r.cadence[5%cadenceSlots].name != 5 || !r.open[2%openSlots].used {
		t.Fatal("swept before ten minutes")
	}
	r.Sweep(1300 + cadenceAge + 1)
	if r.cadence[5%cadenceSlots] != (cadence{}) || r.open[2%openSlots].used {
		t.Fatal("an idle sweep kept aged entries")
	}
}

// A jump of the clock by more than 2^31 ms (read as "earlier" modulo 2^32) does not stall it: the next event
// becomes the clock and the sweep forgets what the jump left behind.
func TestClockJump(t *testing.T) {
	r := New(always{CatAds})
	beacon(r, 1, 5, 1000)
	jump := uint32(1000 + 1<<31 + 5000)
	r.Sweep(jump)
	if r.clock != jump || r.cadence[5%cadenceSlots] != (cadence{}) {
		t.Fatalf("after a jump: clock %d, entry %+v", r.clock, r.cadence[5%cadenceSlots])
	}
	beacon(r, 2, 6, jump+1000)
	r.Sweep(jump + 1000 + cadenceAge + 2000)
	if r.cadence[6%cadenceSlots] != (cadence{}) {
		t.Fatal("the sweep stalled after a jump")
	}
}
