package rometest

import (
	"context"
	"io"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/rome/flowcopy"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

// flowCopyRun fetches flows small objects, one new TCP flow each, over a session across spec, and returns how many
// flows each end armed, the packets of at least 100 bytes the link carried each way (ACK-only packets are
// smaller) and the copy frames the process's streams sent (quic.RepeatCopiesSent: both ends are in this process),
// all from the first flow on: the session's own login stream is over by then.
func flowCopyRun(t *testing.T, switches string, spec linkSpec, flows, object int) (client, relay, up, down, frames uint64) {
	t.Helper()
	exp.Set(switches)
	t.Cleanup(func() { exp.Set("") })
	origin := schedOrigin(t)
	s, link, _ := labSession(t, spec, Options{})
	time.Sleep(300 * time.Millisecond) // the login's own packets, copies and their acknowledgements are over
	big := func(d dirStats) uint64 { return d.packets - d.sizes[0] }
	c0, r0, f0 := flowcopy.ClientArmed.Load(), flowcopy.RelayArmed.Load(), quic.RepeatCopiesSent.Load()
	u0, d0 := big(link.up.snapshot()), big(link.down.snapshot())
	for range flows {
		schedFetch(t, s, origin, true, object)
		time.Sleep(60 * time.Millisecond) // past the last copy's spacing
	}
	client, relay = flowcopy.ClientArmed.Load()-c0, flowcopy.RelayArmed.Load()-r0
	up, down = big(link.up.snapshot())-u0, big(link.down.snapshot())-d0
	frames = quic.RepeatCopiesSent.Load() - f0
	_ = s.Close()
	return
}

// On a clean connection no flow is armed at either end and the wire carries no copy.
func TestRomeFlowCopyCleanSendsNone(t *testing.T) {
	const flows = 8
	client, relay, up, down, frames := flowCopyRun(t, "", labPath(0), flows, 600)
	if client != 0 || relay != 0 {
		t.Fatalf("clean path: %d client and %d relay flows armed, want none", client, relay)
	}
	_, _, offUp, offDown, _ := flowCopyRun(t, "flowcopy=off,flowcopy-relay=off", labPath(0), flows, 600)
	// One-sided, with room for how the answers happen to be packed (the same flows take 26 to 30 downstream
	// packets from run to run): copies for 8 flows are 16 more packets each way
	// (TestRomeFlowCopyAlwaysArmsBothEnds). The stream layer queued no copy frame at all.
	if frames != 0 {
		t.Fatalf("clean path: %d copy frames sent, want none", frames)
	}
	if up > offUp+flows/2 || down > offDown+flows {
		t.Fatalf("clean path: %d up and %d down data packets with the switches, %d and %d without: copies on the wire",
			up, down, offUp, offDown)
	}
}

// With the lab's always-on arm both ends arm every flow, and the copies are on the wire in the planned shape: at
// most Copies more data packets per flow each way, however many frames the flow's start took (the answer's
// headers and body are two or three frames; each copy is one frame with the stream's first Below bytes sent by
// then, SetRepeatWhole), and at least one more per flow. The kill-switches turn each end off whatever the lab arm
// says, and each end alone sends at most Copies copy frames per flow.
func TestRomeFlowCopyAlwaysArmsBothEnds(t *testing.T) {
	const flows = 8
	_, _, offUp, offDown, _ := flowCopyRun(t, "flowcopy=off,flowcopy-relay=off,flowcopy-always", labPath(0), flows, 600)
	client, relay, up, down, frames := flowCopyRun(t, "flowcopy-always", labPath(0), flows, 600)
	if client != flows || relay != flows {
		t.Fatalf("always: %d client and %d relay flows armed, want %d each", client, relay, flows)
	}
	t.Logf("data packets for %d flows: up %d (off %d), down %d (off %d); %d copy frames", flows, up, offUp, down, offDown, frames)
	if frames > 2*flowcopy.Copies*flows {
		t.Errorf("%d copy frames for %d flows, want at most %d each way per flow", frames, flows, flowcopy.Copies)
	}
	for _, d := range []struct {
		name    string
		on, off uint64
	}{{"up", up, offUp}, {"down", down, offDown}} {
		if d.on < d.off+flows {
			t.Errorf("%s: %d data packets with the copies, %d without: want at least one copy per flow", d.name, d.on, d.off)
		}
		// A packet per flow of room for how the answers happen to be packed from run to run
		// (TestRomeFlowCopyCleanSendsNone); the copy frames above are the exact count.
		if d.on > d.off+flowcopy.Copies*flows+flows {
			t.Errorf("%s: %d data packets with the copies, %d without: more than %d copies per flow", d.name, d.on, d.off, flowcopy.Copies)
		}
	}
	for _, end := range []struct {
		switches      string
		client, relay uint64
	}{{"flowcopy=off,flowcopy-always", 0, flows}, {"flowcopy-relay=off,flowcopy-always", flows, 0}} {
		client, relay, _, _, frames = flowCopyRun(t, end.switches, labPath(0), flows, 600)
		if client != end.client || relay != end.relay {
			t.Fatalf("%s: %d client and %d relay flows armed, want %d and %d", end.switches, client, relay, end.client, end.relay)
		}
		if frames < flows || frames > flowcopy.Copies*flows {
			t.Errorf("%s: %d copy frames from the one armed end, want %d to %d", end.switches, frames, flows, flowcopy.Copies*flows)
		}
	}
}

// A copy leaves only while the stream's start is unacknowledged and the connection is not busy (quic-go patch 38's
// rules, third_party/quic-go/cuven_repeat_test.go): a flow whose answer is a bulk download sends more than Busy
// within the spacing, so its start is not copied downstream beyond what a short flow's is.
func TestRomeFlowCopyBusyFlowAddsNoBulkCopies(t *testing.T) {
	const flows, object = 3, 1 << 20
	_, _, _, offDown, _ := flowCopyRun(t, "flowcopy=off,flowcopy-relay=off,flowcopy-always", labPath(0), flows, object)
	client, relay, _, down, _ := flowCopyRun(t, "flowcopy-always", labPath(0), flows, object)
	if client != flows || relay != flows {
		t.Fatalf("always: %d client and %d relay flows armed, want %d each", client, relay, flows)
	}
	// 1 MiB is about 900 packets a flow; the copies may add at most Copies packets a flow, never a share of the bulk.
	if down > offDown+flowcopy.Copies*flows+offDown/50 {
		t.Fatalf("bulk downloads: %d data packets with the copies, %d without", down, offDown)
	}
}

// On a path that loses packets both ends come to arm their flows without the lab arm, and each end, run alone
// with small answers (a 64 KiB answer is past Busy within the spacing, so its start is not copied downstream),
// sends at most Copies copy frames, one packet each, per flow it armed.
func TestRomeFlowCopyArmsAfterLoss(t *testing.T) {
	const flows = 40
	client, relay, _, _, _ := flowCopyRun(t, "", labPath(0.08), flows, 64<<10)
	t.Logf("8 %% loss, %d flows of 64 KiB: %d armed at the client, %d at the relay", flows, client, relay)
	if client == 0 || relay == 0 {
		t.Fatalf("8 %% loss: %d client and %d relay flows armed, want both ends to arm", client, relay)
	}
	for _, end := range []struct{ name, switches string }{{"up", "flowcopy-relay=off"}, {"down", "flowcopy=off"}} {
		client, relay, _, _, frames := flowCopyRun(t, end.switches, labPath(0.08), flows, 600)
		armed := client + relay
		t.Logf("8 %% loss, %s only, %d flows of 600 B: %d armed, %d copy frames", end.name, flows, armed, frames)
		if client != 0 && relay != 0 || armed == 0 {
			t.Fatalf("%s only: %d client and %d relay flows armed", end.name, client, relay)
		}
		if frames == 0 || frames > flowcopy.Copies*armed {
			t.Errorf("%s: %d copy frames for %d armed flows, want 1 to %d (at most %d per flow)", end.name, frames, armed, flowcopy.Copies*armed, flowcopy.Copies)
		}
	}
}

// The client arms a request that asks the relay for a new TCP flow (a flow's first request, or one sent again as a
// fresh request) and nothing else: not the session request, and not the request that resumes a flow on a new
// connection (the relay arms fresh flows only, too). With the lab's always-on arm,
// from before the session starts: one flow, one armed stream; the connection is cut, the session and the flow
// resume on a new one, and the count has not moved.
func TestRomeFlowCopyArmsNewFlowsOnly(t *testing.T) {
	exp.Set("flowcopy-always")
	t.Cleanup(func() { exp.Set("") })
	echo := EchoTCP(t)
	c0 := flowcopy.ClientArmed.Load()
	r := Start(t, Options{Resume: true})
	link := r.NewUser(t, "")
	s := romeclient.New(romeclient.Config{Link: link, Order: []romeclient.CarrierKind{romeclient.CarrierQ},
		Tickets: romeclient.NewTicketStore(link)})
	t.Cleanup(func() { _ = s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := flowcopy.ClientArmed.Load() - c0; n != 0 {
		t.Fatalf("%d streams armed by the session's start, want none: the session request is not a flow", n)
	}
	c, err := s.OpenTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoOnce := func(msg string) {
		t.Helper()
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
			t.Fatalf("echo %q: %q, %v", msg, got, err)
		}
	}
	echoOnce("before the cut")
	if n := flowcopy.ClientArmed.Load() - c0; n != 1 {
		t.Fatalf("%d streams armed after one new flow, want 1", n)
	}
	before := s.Stats().Reconnections
	if r.Cut() == 0 {
		t.Fatal("the relay had no connection to cut")
	}
	deadline := time.Now().Add(15 * time.Second)
	for s.Stats().Reconnections == before || s.Stats().Carrier == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the session did not re-attach after the cut")
		}
		time.Sleep(20 * time.Millisecond)
	}
	echoOnce("after the resume")
	if st := s.Stats(); st.FlowsResumed == 0 {
		t.Fatalf("the flow was not resumed (stats %+v): the test needs a resume request", st)
	}
	if n := flowcopy.ClientArmed.Load() - c0; n != 1 {
		t.Fatalf("%d streams armed after the resume, want still 1: a resumed flow's request and the new session request are not armed", n)
	}
}
