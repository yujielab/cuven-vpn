package rometest

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/rome/flowcopy"
)

// flowCopyRun fetches flows small objects, one new TCP flow each, over a session across spec, and returns how many
// flows each end armed and the packets of at least 100 bytes the link carried each way (ACK-only packets are
// smaller) from the first flow on.
func flowCopyRun(t *testing.T, switches string, spec linkSpec, flows, object int) (client, relay, up, down uint64) {
	t.Helper()
	exp.Set(switches)
	t.Cleanup(func() { exp.Set("") })
	origin := schedOrigin(t)
	s, link, _ := labSession(t, spec, Options{})
	time.Sleep(300 * time.Millisecond) // the login's own packets and their acknowledgements are over
	big := func(d dirStats) uint64 { return d.packets - d.sizes[0] }
	c0, r0 := flowcopy.ClientArmed.Load(), flowcopy.RelayArmed.Load()
	u0, d0 := big(link.up.snapshot()), big(link.down.snapshot())
	for range flows {
		schedFetch(t, s, origin, true, object)
		time.Sleep(60 * time.Millisecond) // past the last copy's spacing
	}
	client, relay = flowcopy.ClientArmed.Load()-c0, flowcopy.RelayArmed.Load()-r0
	up, down = big(link.up.snapshot())-u0, big(link.down.snapshot())-d0
	_ = s.Close()
	return
}

// On a clean connection no flow is armed at either end and the wire carries no copy.
func TestRomeFlowCopyCleanSendsNone(t *testing.T) {
	const flows = 8
	client, relay, up, down := flowCopyRun(t, "", labPath(0), flows, 600)
	if client != 0 || relay != 0 {
		t.Fatalf("clean path: %d client and %d relay flows armed, want none", client, relay)
	}
	_, _, offUp, offDown := flowCopyRun(t, "flowcopy=off,flowcopy-relay=off", labPath(0), flows, 600)
	// One-sided, with room for how the answers happen to be packed (the same flows take 26 to 30 downstream
	// packets from run to run): copies for 8 flows are 16 more packets upstream and about 30 more downstream
	// (TestRomeFlowCopyAlwaysArmsBothEnds).
	if up > offUp+flows/2 || down > offDown+flows {
		t.Fatalf("clean path: %d up and %d down data packets with the switches, %d and %d without: copies on the wire",
			up, down, offUp, offDown)
	}
}

// With the lab's always-on arm both ends arm every flow, and the copies are on the wire: more data packets each
// way than without, at least one more per flow and at most Copies more per packet the flows sent (each frame of a
// flow's first 1200 B is copied on its own: the request is one packet, the answer's headers and body are two or
// three). The kill-switches turn each end off whatever the lab arm says.
func TestRomeFlowCopyAlwaysArmsBothEnds(t *testing.T) {
	const flows = 8
	_, _, offUp, offDown := flowCopyRun(t, "flowcopy=off,flowcopy-relay=off,flowcopy-always", labPath(0), flows, 600)
	client, relay, up, down := flowCopyRun(t, "flowcopy-always", labPath(0), flows, 600)
	if client != flows || relay != flows {
		t.Fatalf("always: %d client and %d relay flows armed, want %d each", client, relay, flows)
	}
	t.Logf("data packets for %d flows: up %d (off %d), down %d (off %d)", flows, up, offUp, down, offDown)
	for _, d := range []struct {
		name    string
		on, off uint64
	}{{"up", up, offUp}, {"down", down, offDown}} {
		if d.on < d.off+flows {
			t.Errorf("%s: %d data packets with the copies, %d without: want at least one copy per flow", d.name, d.on, d.off)
		}
		if d.on > d.off*(1+flowcopy.Copies)+2 {
			t.Errorf("%s: %d data packets with the copies, %d without: more than %d copies per packet", d.name, d.on, d.off, flowcopy.Copies)
		}
	}
	client, relay, _, _ = flowCopyRun(t, "flowcopy=off,flowcopy-always", labPath(0), flows, 600)
	if client != 0 || relay != flows {
		t.Fatalf("flowcopy=off: %d client and %d relay flows armed, want 0 and %d", client, relay, flows)
	}
	client, relay, _, _ = flowCopyRun(t, "flowcopy-relay=off,flowcopy-always", labPath(0), flows, 600)
	if client != flows || relay != 0 {
		t.Fatalf("flowcopy-relay=off: %d client and %d relay flows armed, want %d and 0", client, relay, flows)
	}
}

// A copy leaves only while the stream's start is unacknowledged and the connection is not busy (quic-go patch 38's
// rules, third_party/quic-go/cuven_repeat_test.go): a flow whose answer is a bulk download sends more than Busy
// within the spacing, so its start is not copied downstream beyond what a short flow's is.
func TestRomeFlowCopyBusyFlowAddsNoBulkCopies(t *testing.T) {
	const flows, object = 3, 1 << 20
	_, _, _, offDown := flowCopyRun(t, "flowcopy=off,flowcopy-relay=off,flowcopy-always", labPath(0), flows, object)
	client, relay, _, down := flowCopyRun(t, "flowcopy-always", labPath(0), flows, object)
	if client != flows || relay != flows {
		t.Fatalf("always: %d client and %d relay flows armed, want %d each", client, relay, flows)
	}
	// 1 MiB is about 900 packets a flow; the copies may add at most Copies packets a flow, never a share of the bulk.
	if down > offDown+flowcopy.Copies*flows+offDown/50 {
		t.Fatalf("bulk downloads: %d data packets with the copies, %d without", down, offDown)
	}
}

// On a path that loses packets both ends come to arm their flows without the lab arm.
func TestRomeFlowCopyArmsAfterLoss(t *testing.T) {
	const flows = 40
	client, relay, _, _ := flowCopyRun(t, "", labPath(0.08), flows, 64<<10)
	t.Logf("8 %% loss, %d flows of 64 KiB: %d armed at the client, %d at the relay", flows, client, relay)
	if client == 0 || relay == 0 {
		t.Fatalf("8 %% loss: %d client and %d relay flows armed, want both ends to arm", client, relay)
	}
}
