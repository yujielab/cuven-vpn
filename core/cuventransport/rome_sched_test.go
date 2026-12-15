package cuventransport

import (
	"errors"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/rome/sched"
)

// A flow's downlink is written in parts cut at the scheduling classes' bounds, each part after its urgency is set:
// no byte past a bound leaves ahead of its class, and every byte is written once, in order.
func TestRomeSchedWrites(t *testing.T) {
	type part struct {
		urgency int8
		n       int
	}
	var parts []part
	var urgency int8
	st := &romeFlowStream{}
	st.pri = sched.NewBudget().NewFlow(func(u int8, incremental bool) {
		if !incremental {
			t.Error("a flow's stream must be incremental: flows of one class share the connection")
		}
		urgency = u
	})
	data := make([]byte, 3<<20)
	for i := range data {
		data[i] = byte(i * 7)
	}
	var got []byte
	write := func(b []byte) (int, error) {
		parts = append(parts, part{urgency, len(b)})
		got = append(got, b...)
		return len(b), nil
	}
	// The relay's bulk reads are 128 KiB.
	for off := 0; off < len(data); off += 128 << 10 {
		if err := st.writeSched(write, data[off:off+128<<10]); err != nil {
			t.Fatal(err)
		}
	}
	if string(got) != string(data) {
		t.Fatal("the bytes written differ from the bytes given")
	}
	sent := 0
	for _, p := range parts {
		want := sched.UrgencyBulk
		switch {
		case sent < sched.HeadBytes:
			want = sched.UrgencyHead
			if sent+p.n > sched.HeadBytes {
				t.Fatalf("a head write of %d bytes at %d crosses the bound", p.n, sent)
			}
		case sent < sched.MidBytes:
			want = sched.UrgencyMid
			if sent+p.n > sched.MidBytes {
				t.Fatalf("a mid write of %d bytes at %d crosses the bound", p.n, sent)
			}
		}
		if p.urgency != want {
			t.Fatalf("bytes at %d left at urgency %d, want %d", sent, p.urgency, want)
		}
		sent += p.n
	}
	// A write error ends the write at once.
	fail := errors.New("stream reset")
	calls := 0
	err := (&romeFlowStream{pri: sched.NewBudget().NewFlow(func(int8, bool) {})}).writeSched(func([]byte) (int, error) {
		calls++
		return 0, fail
	}, data)
	if err != fail || calls != 1 {
		t.Fatalf("err %v after %d writes, want the stream's error after one", err, calls)
	}
	// An unscheduled stream (carrier T, sched=off) writes the buffer as it is.
	calls = 0
	if err := (&romeFlowStream{}).writeSched(func(b []byte) (int, error) { calls++; return len(b), nil }, data); err != nil || calls != 1 {
		t.Fatalf("unscheduled: err %v, %d writes", err, calls)
	}
}

// The switch is built in, and sched=off gives connections no budget (their flows are then not scheduled).
func TestRomeSchedSwitch(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("")
	if !exp.On(sched.Switch) {
		t.Fatal("sched is not built in")
	}
	exp.Set("sched=off")
	if exp.On(sched.Switch) {
		t.Fatal("sched=off leaves the switch on")
	}
	var none *sched.Budget
	if none.NewFlow(func(int8, bool) {}) != nil {
		t.Fatal("no budget must give no flow")
	}
}
