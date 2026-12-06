//go:build fieldlab && advlab && linux

package connect

import (
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// TestFlowSlotsFreed loads the 50-host page four times on one Rome session: 200 short flows, twice the user's
// default limit of 96 open flows. Every load must pass: a finished flow must give its slot back. (Before the lab
// client sent a flow's last ROME_FLOW_ACK when the flow finished, the server kept each finished flow and the second
// load got 429 connection_limit_reached.)
func TestFlowSlotsFreed(t *testing.T) {
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" || os.Geteuid() != 0 {
		t.Skip("set CUVEN_FIELDLAB=1 and FIELDLAB_BIN and run as root")
	}
	for _, row := range []string{"rome-bbr", "rome-bbr-t"} {
		p := romelab.Rows(bin, os.Getenv("FIELDLAB_KEEP"))[row]
		b, err := speed.StartBridge("slots", speed.PagePaths()[0], 1)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer b.Close()
			stop, err := speed.StartOrigin(b, "cubic")
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			s, err := p.Start(b)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			for load := 1; load <= 4; load++ {
				r, err := speed.Run(b, s, speed.Job{Kind: "page", Seed: 1, Hosts: 50, Deadline: 60 * time.Second, Sender: "cubic"})
				if err != nil {
					t.Errorf("%s: page load %d of 4 on one session: %v", row, load, err)
					return
				}
				t.Logf("%s: page load %d: %.2f s", row, load, r.Seconds)
			}
		}()
	}
}
